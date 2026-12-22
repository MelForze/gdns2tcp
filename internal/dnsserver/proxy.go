package dnsserver

import (
	"bytes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

const (
	// reverseTTL is the per-cid idle timeout. Operator's TCP socket sets this
	// indirectly: if the operator vanishes, the per-cid buffers drain and the
	// cleanup goroutine reaps them after this window.
	//
	// 30 minutes covers typical long-running interactive sessions (vim, top,
	// watch, log tails) that sit idle between bursts of input. Shorter would
	// kill SSH sessions mid-session; longer would let dead cids sit around
	// chewing memory on busy servers.
	reverseTTL = 30 * time.Minute

	// reverseMaxBufBytes caps each direction's queued bytes per cid. Past this
	// the producing side blocks: SOCKS5 reader pauses when operator→agent is
	// full; agent's awrite is told FULL and retries.
	reverseMaxBufBytes = 1 << 20

	// reverseMaxConn caps concurrent live tunnels server-wide.
	reverseMaxConn = 64

	proxyDisabledResponse = "Proxy is disabled."
	proxyAuthFailResponse = authFailedResponse

	// reverseDefaultWatchdogWindow is the default first-accept window. Per-
	// server instance config overrides it via Config.ProxyWatchdogWindow so
	// tests can shrink it without sharing state across goroutines.
	reverseDefaultWatchdogWindow = 30 * time.Second

	// reverseLeaseTTL is how long an OPEN handed to an agent stays reserved
	// for that exact poll request.  DNS is lossy: deleting an item from the
	// queue before the agent has acknowledged it made one dropped apoll reply
	// strand a SOCKS connection until its idle timeout.
	reverseLeaseTTL = 10 * time.Second

	// reverseOpenTimeout bounds the time an operator waits for the agent to
	// dial the requested target before SOCKS CONNECT receives a failure.
	reverseOpenTimeout = 15 * time.Second

	// proxyResponseTTL retains an axchg response long enough for the agent to
	// retry exactly the same QNAME after a UDP/TCP timeout.  It is deliberately
	// shorter than reverseLeaseTTL; the periodic janitor also bounds the map.
	proxyResponseTTL      = 30 * time.Second
	maxProxyResponseCache = 512
	maxOutboundUnacked    = 128

	// readRetransmitMinDelay floors how long a retained (read-ACK pending)
	// outbound chunk may sit before a fresh poll re-sends it. The read ACK
	// is latent by design — it piggybacks on a LATER request and only
	// advances after the agent wrote the bytes to its target — so on a
	// healthy channel every delivered chunk is "un-acked" for at least one
	// round-trip plus the agent's reorder/write queue. Re-sending during
	// that window is a duplicate pull: the agent's seq reorder drops the
	// copy (byte-exact target stream) but burns a DNS round and double-
	// counts the payload (O1/O3: down carried 1.2-2.4x the useful bytes at
	// 0% loss). 250 ms matches the agent-side query RTO floor; a genuinely
	// lost answer is re-sent after this delay instead of on the very next
	// poll.
	readRetransmitMinDelay = 250 * time.Millisecond
	// readRetransmitMaxDelay caps the (per-conn adaptive) retransmit delay
	// so a chatty pipeline that keeps ACKing late cannot push recovery of a
	// lost chunk out unboundedly.
	readRetransmitMaxDelay = 8 * time.Second
)

// reverseConn carries one tunnel: the operator's local TCP socket on one end
// and the byte buffers polled by the agent on the other. Two ring-buffer-ish
// bytes.Buffer instances back each direction.
//
// awriteWindow caps how far ahead the agent's awrite seq is allowed to run
// past the next-expected one. axchgWorkers=32 on the agent + an in-channel
// queue of 32 jobs + axchgRetries=3 multiplying each seq's lifetime under
// packet loss adds up to ~96 worst-case in-flight seqs. On fast transports
// (TCP DNS over LAN / loopback) workers cycle much faster than the server
// drains, easily doubling or tripling the naive estimate. 512 covers the
// realistic burst without meaningful memory cost (~42 KB of oooWrite map
// entries at 84 bytes/chunk).
const awriteWindow = 512

type reverseConn struct {
	target   string // "host:port" — agent dials this
	operator net.Conn
	aead     cipher.AEAD
	// codec is the compression codec for this tunnel's payload chunks. It
	// starts as the process-wide shared Compressor and is swapped once the
	// agent ships a per-stream dictionary (adict, A5) — the replacement
	// still decodes 0x00/0x01/0x02 frames, so in-flight chunks stay valid
	// across the swap. Atomic: hot Encode/Decode run without rc.mu.
	codec      atomic.Pointer[gproxy.Compressor]
	sessionKey [32]byte
	mu         sync.Mutex
	// writeMu serialises the writev to rc.operator so concurrent awrite/
	// axchg drains don't interleave bytes on the operator socket. It's
	// held only across the syscall — drain itself runs under rc.mu.
	writeMu     sync.Mutex
	opToAgent   bytes.Buffer
	opCond      *sync.Cond
	seqAgentIn  uint64 // last contiguously written awrite seq
	seqOpToA    uint64 // next aread seq to issue
	oooWrite    map[uint64][]byte
	agentClosed bool
	agentEOF    bool // target finished sending; operator may still send requests
	opClosed    bool
	expires     time.Time

	// Compact-wire (v4) slot alias. cid is the full 16-hex identity that key
	// derivation binds to; slot, once assigned at the v4 aopen handshake, is
	// a 3-hex label carrying the same identity with 13 fewer QNAME chars on
	// every subsequent query. Registered as an alias entry in
	// reverseState.conns so every lookup path works unchanged.
	cid  string
	slot string

	// Per-stream dictionary assembly (A5). The agent ships its raw-content
	// dictionary in adict chunks (authenticated, replay-safe by idempotent
	// byte placement, fingerprint-keyed against cross-dict mixing); on
	// completion the codec above is swapped to one that decodes 0x03 frames
	// with this dictionary. All guarded by rc.mu.
	dictBuf   []byte
	dictCover []byte
	dictHave  int
	dictDone  bool
	// dictTargetFP is the ownership key of the current reassembly: the fp
	// label of the first accepted fragment (gproxy.AdictFPLabel). A
	// fragment announcing any other fingerprint is a foreign dictionary
	// and is rejected before it contributes a single byte.
	dictTargetFP uint32
	// dictFP is the fingerprint of the INSTALLED dictionary (valid once
	// dictDone); late duplicates and the fingerprinted "DONE" replies key
	// off it.
	dictFP uint32

	// readRatioHint is the downlink packer's fitted plaintext/encoded ratio
	// (A4c) — the symmetric twin of the agent's write-side ratioHint in
	// pickWriteChunkLen. Guarded by rc.mu with the drain.
	readRatioHint float64

	// Lease/open negotiation.  New agents include a unique poll ID in apoll
	// and then send aopen once the target dial succeeds or fails.  Legacy
	// apoll (without a poll ID) remains supported and resolves openReady at
	// pickup time, preserving compatibility with already deployed agents.
	leaseID      string
	leaseExpires time.Time
	leaseModern  bool
	leaseVersion byte
	openReady    chan struct{}
	openOnce     sync.Once
	openStatus   byte
	openPollID   string

	// responseCache makes axchg idempotent by request nonce. Completed entries
	// keep only headers and the DATA sequence; the payload itself lives once in
	// outbound until read ACK. This avoids retaining hundreds of independent
	// ~64 KiB TCP TXT payloads per tunnel.
	responseCache map[uint64]*cachedProxyResponse
	// outbound holds server->agent chunks until the agent acknowledges the
	// highest contiguous sequence it has written to the local target.
	outbound              map[uint64]outboundProxyResponse
	outboundPlainBytes    int
	outboundReservedBytes int
	outboundInFlight      int
	readAck               uint64
	// readRTT/readRTTVar track the observed chunk commit -> read ACK
	// latency (RFC 6298-style EWMA, O3). They size the retransmit delay for
	// retained outbound chunks: on a healthy channel an ACK lands within
	// about one delivery+ack cycle, so re-sending earlier is always a
	// duplicate. Guarded by rc.mu with the drain.
	readRTT                time.Duration
	readRTTVar             time.Duration
	lastPayloadTime        atomic.Int64
	operatorWritesInFlight atomic.Int32

	// Anti-replay window for read-side commands (aread/aclose).  A 64-bit
	// bitmap was smaller but rejected valid replies with the UDP worker count
	// (96) whenever scheduling reordered more than 64 requests.  Keep a
	// bounded set instead; entries older than nonceReplayWindow are pruned.
	nonceFloor        uint64
	nonceSeen         map[uint64]struct{}
	noncePruneCounter int

	// responseOrder is the insertion-order FIFO behind responseCache
	// (audit OPT-008): eviction pops the oldest nonces instead of scanning
	// the whole map. Nonces are monotonic per direction, so the queue front
	// is always the oldest insertion. Fresh in-flight entries are re-queued
	// at the back; the temporary overflow is bounded by the in-flight count
	// (longPollWindow), and consumed/retried nonces are skipped for free.
	responseOrder     []uint64
	responseOrderHead int

	// readWaiters fans the "new operator bytes" signal out to every
	// long-poll axchg/aread that's currently parked. reversePumpOperator
	// closes them all on each opToAgent.Write so any in-flight long-poll
	// wakes up immediately (Шаг C). Slice is drained on each signal —
	// waiters re-register on their next call if they need to wait again.
	readWaiters []chan struct{}

	lastAxchgTime    time.Time
	axchgHadData     bool
	adaptivePollWind time.Duration

	// tunnelEnd is closed exactly once when the tunnel ends (agentClosed
	// marked by reverseCloseConn). reverseAwaitAgentClose parks on it
	// after the operator half-closes its write side, keeping the SOCKS
	// socket open for the remaining target→operator bytes. Lazily
	// created under rc.mu so reverseConn zero values (and direct test
	// construction) keep working.
	tunnelEnd     chan struct{}
	tunnelEndOnce sync.Once
}

type cachedProxyResponse struct {
	done        chan struct{}
	ready       bool
	writeStatus string
	readHead    string
	readSeq     uint64
	expires     time.Time
	// segments retains a full aread response (audit F-4). aread does not
	// keep its drained chunk in outbound like axchg does, so the only way
	// a duplicate-nonce retry can get a byte-identical answer is to cache
	// the segment list itself. nil means the axchg header+outbound
	// materialization path below.
	segments []string
}

type outboundProxyResponse struct {
	segments   []string
	plainBytes int
	// lastSent/sends pace the re-send of a retained chunk that the agent has
	// not acknowledged yet (O3): lastSent stamps the most recent delivery
	// attempt and drives the retransmit timer; sends feeds the per-send
	// exponential backoff.
	lastSent time.Time
	sends    int
}

// signalOneReaderLocked wakes a single parked aread/axchg — the one that
// has been waiting the longest (FIFO). The remaining waiters stay parked.
// Used when new operator bytes arrive: only one worker needs to wake up,
// drain the chunk, and ship it; the rest would just see EMPTY on a
// pure-read axchg, wasting one DNS round-trip each.
//
// Caller must hold rc.mu. Safe to call when readWaiters is empty.
func (rc *reverseConn) signalOneReaderLocked() {
	if len(rc.readWaiters) == 0 {
		return
	}
	ch := rc.readWaiters[0]
	rc.readWaiters = rc.readWaiters[1:]
	close(ch)
}

// signalReadersForBufferLocked wakes as many parked aread/axchg workers
// as it takes to drain the current opToAgent backlog under one worker's
// clamp.  One aread/axchg pulls at most (maxRead-1) bytes; when a pump
// write leaves the buffer larger than that, a single wake would let the
// remainder sit in opToAgent until another parked worker's own
// longPollWindow expires — a ~150 ms latency spike per burst.
//
// Divide by the SMALLER per-worker clamp (UDP MaxReadBytes) so the
// estimate leans toward waking one worker more than strictly needed.
// Extra wakes cost at most one DNS round-trip apiece (worker sees EMPTY
// and re-parks); under-counting is the failure mode we want to avoid.
//
// Caller must hold rc.mu. Safe to call when readWaiters is empty.
func (rc *reverseConn) signalReadersForBufferLocked() {
	desired := (rc.opToAgent.Len() + gproxy.MaxReadBytes - 1) / gproxy.MaxReadBytes
	if desired < 1 {
		desired = 1
	}
	for wakes := 0; wakes < desired && len(rc.readWaiters) > 0; wakes++ {
		rc.signalOneReaderLocked()
	}
}

// closeAllReadersLocked wakes every currently parked aread/axchg at once.
// Used on tunnel teardown (reverseCloseConn) so every worker observes
// CLOSED and exits — none should keep parking on a dead cid.
//
// Caller must hold rc.mu. Safe to call when readWaiters is empty.
func (rc *reverseConn) closeAllReadersLocked() {
	for _, w := range rc.readWaiters {
		close(w)
	}
	rc.readWaiters = nil
}

// drainContiguousWritesLocked pulls every in-order chunk out of oooWrite
// starting at seqAgentIn+1, advances rc.seqAgentIn to the last consumed
// seq, and returns the chunks as a net.Buffers. Caller must hold rc.mu.
//
// Advancing under rc.mu — together with writeMu serialising the actual
// writev — is what closes the duplicate-seq race: a concurrent awrite for
// any seq ≤ rc.seqAgentIn now correctly fast-paths to "ACK seq" instead of
// re-storing into oooWrite and re-delivering the same bytes to the
// operator socket. The writev itself runs unlocked from rc.mu, so other
// callers can keep filling oooWrite in the meantime, but writeMu keeps
// their writev's serialised behind ours — preserving stream order.
//
// Picking the batch upfront (rather than write-one-then-relock) collapses
// N operator.Write syscalls into a single writev, which on bulk inbound
// traffic was the dominant CPU cost on the server side.
func (rc *reverseConn) drainContiguousWritesLocked(maxBatch int) net.Buffers {
	if rc.oooWrite == nil {
		return nil
	}
	var batch net.Buffers
	for {
		if maxBatch > 0 && len(batch) >= maxBatch {
			break
		}
		next := rc.seqAgentIn + 1
		data, ok := rc.oooWrite[next]
		if !ok {
			break
		}
		delete(rc.oooWrite, next)
		batch = append(batch, data)
		rc.seqAgentIn = next
	}
	if len(batch) > 0 {
		rc.operatorWritesInFlight.Add(1)
	}
	return batch
}

// commitOperatorWrite runs the actual writev on the operator socket. Caller
// must reserve a nonempty batch via drainContiguousWritesLocked and hold
// rc.writeMu (acquired before releasing rc.mu — see the
// drain-then-write pattern in applyAxchgWrite and proxyAgentWrite). The
// rc.mu → rc.writeMu locking order keeps two concurrent drains from
// reordering bytes on the operator socket: whoever grabbed writeMu first
// also drained first, so their writev runs first.
//
// A short write (n < total bytes) means the operator stream is now
// truncated relative to seqAgentIn and unrecoverable; we surface it as an
// error so the caller tears the tunnel down.
//
// Every failure ships a machine-scannable marker (opwrite-timeout /
// opwrite-eof / opwrite-shortv) so a live `ERR write` teardown can be
// classified without a code dive — this is the distinction that separates
// the rare curl_rc=28 / curl_rc=52 class ("eternal pause" semantics) from a
// plain operator-side disconnect. The marker text is part of the telemetry
// surface; do not rename it inline without a corresponding UPGRADE.md record.
type operatorWriteError struct {
	cause string
	err   error
}

func (e *operatorWriteError) Error() string {
	return fmt.Sprintf("%s: %v", e.cause, e.err)
}

func (e *operatorWriteError) Unwrap() error { return e.err }

func (rc *reverseConn) commitOperatorWrite(batch net.Buffers) error {
	defer rc.operatorWritesInFlight.Add(-1)
	want := int64(0)
	for _, b := range batch {
		want += int64(len(b))
	}
	rc.operator.SetWriteDeadline(time.Now().Add(30 * time.Second))
	n, err := batch.WriteTo(rc.operator)
	rc.operator.SetWriteDeadline(time.Time{})
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return &operatorWriteError{"opwrite-timeout", err}
		}
		return &operatorWriteError{"opwrite-eof", err}
	}
	if n != want {
		return &operatorWriteError{"opwrite-shortv", fmt.Errorf("short writev: wrote %d of %d", n, want)}
	}
	rc.lastPayloadTime.Store(time.Now().UnixNano())
	return nil
}

// drainBatchSize caps how many chunks a single writev can carry. The cap
// keeps any one drain from monopolising rc.mu and lets other axchg calls
// progress between batches.
const drainBatchSize = 32

// awaitReadData parks the caller for up to window while waiting for new
// op→agent bytes. Returns true if data arrived (or the tunnel closed),
// false on plain timeout. Used by collectAxchgRead's long-poll path.
//
// Long-polling halves perceived latency on interactive traffic: an SSH
// keystroke from the operator arrives on the server, signals the parked
// axchg, and the agent gets the chunk inside one RTT instead of waiting
// for its next poll tick (which used to add up to cfg.pollMax = 200ms).
func (rc *reverseConn) awaitReadData(window time.Duration) bool {
	rc.mu.Lock()
	if rc.opToAgent.Len() > 0 || rc.opClosed || rc.agentClosed {
		rc.mu.Unlock()
		return true
	}
	ch := make(chan struct{})
	rc.readWaiters = append(rc.readWaiters, ch)
	rc.mu.Unlock()

	timer := time.NewTimer(window)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		// Best-effort de-registration; if a signal already fired we'll
		// harmlessly remove a closed channel.
		rc.mu.Lock()
		for i, w := range rc.readWaiters {
			if w == ch {
				last := len(rc.readWaiters) - 1
				rc.readWaiters[i] = rc.readWaiters[last]
				rc.readWaiters[last] = nil
				rc.readWaiters = rc.readWaiters[:last]
				break
			}
		}
		rc.mu.Unlock()
		return false
	}
}

// longPollWindow caps how long a single aread/axchg waits for data before
// returning EMPTY. Picked to fit comfortably inside the DNS resolver's
// default UDP timeout (5s) while being long enough that an idle SSH
// session needs ~5 round-trips per second instead of ~50 with cfg.pollMax.
const longPollWindow = 150 * time.Millisecond

// acceptNonce returns true if n hasn't been seen yet in this cid's sliding
// window. Caller must hold rc.mu.
const nonceReplayWindow = 65536

const noncePruneBatch = 512

func (rc *reverseConn) acceptNonce(n uint64) bool {
	if n == 0 {
		return false
	}
	if rc.nonceSeen == nil {
		rc.nonceSeen = make(map[uint64]struct{}, nonceReplayWindow)
	}
	if rc.nonceFloor > nonceReplayWindow && n+nonceReplayWindow < rc.nonceFloor {
		return false
	}
	if n > rc.nonceFloor {
		rc.nonceFloor = n
	}
	if _, exists := rc.nonceSeen[n]; exists {
		return false
	}
	rc.nonceSeen[n] = struct{}{}
	rc.noncePruneCounter++
	// Rebuild only once the set has grown to twice the replay window
	// (audit OPT-008): the previous every-512-nonces rebuild copied a
	// ~65K-entry map ~166K times per second on the bulk path and forced a
	// fresh multi-megabyte map allocation every ~0.4 s (constant GC
	// pauses). Retaining up to 2×window entries is strictly more
	// conservative for replay rejection and amortizes the rebuild over
	// 128× more accepts.
	if rc.noncePruneCounter >= noncePruneBatch && len(rc.nonceSeen) > 2*nonceReplayWindow {
		rc.noncePruneCounter = 0
		cutoff := rc.nonceFloor - nonceReplayWindow
		fresh := make(map[uint64]struct{}, len(rc.nonceSeen))
		for seen := range rc.nonceSeen {
			if seen >= cutoff {
				fresh[seen] = struct{}{}
			}
		}
		rc.nonceSeen = fresh
	}
	return true
}

func cloneSegments(in []string) []string {
	return append([]string(nil), in...)
}

// beginResponse either reserves a nonce for the caller that will compute its
// response, or returns a previously cached/in-flight response.  rc.mu must be
// held by the caller.  An in-flight duplicate waits outside the lock so DNS
// retries cannot race a long-poll and turn into false replay failures.
func (rc *reverseConn) beginResponse(nonce uint64, now time.Time) (cached []string, wait <-chan struct{}, owner bool) {
	if rc.responseCache == nil {
		rc.responseCache = make(map[uint64]*cachedProxyResponse)
	}
	if entry, ok := rc.responseCache[nonce]; ok {
		if entry.ready && now.Before(entry.expires) {
			return rc.materializeCachedResponseLocked(entry), nil, false
		}
		if !entry.ready {
			// If the owner has run past its deadline it is presumed dead
			// (goroutine leak, panic before finishResponse, ...). Free the
			// slot and re-become owner so the request does not stall on a
			// waiter chain to a channel nobody will close.
			if !now.Before(entry.expires) {
				if entry.done != nil {
					close(entry.done)
					entry.done = nil
				}
				delete(rc.responseCache, nonce)
			} else {
				return nil, entry.done, false
			}
		} else {
			delete(rc.responseCache, nonce)
		}
	}
	if len(rc.responseCache) >= maxProxyResponseCache {
		// FIFO eviction via the insertion-order queue (audit OPT-008):
		// the previous three full-map scans per insert dominated the
		// bulk-echo CPU profile (maps.(*Iter).Next 8.4 % + most of
		// beginResponse's 13.4 %). Popping the queue front is O(1)
		// amortized and preserves the original guarantees: expired or
		// completed entries are evicted first, a fresh in-flight entry is
		// re-queued and never closed prematurely.
		rc.evictResponseCacheLocked(now)
	}
	// expires here bounds how long an owner may take before being reclaimed.
	// finishResponse resets it once the entry becomes ready.  proxyResponseTTL
	// is generous compared to the ~150 ms longPollWindow the read side uses.
	rc.responseCache[nonce] = &cachedProxyResponse{done: make(chan struct{}), expires: now.Add(proxyResponseTTL)}
	rc.responseOrder = append(rc.responseOrder, nonce)
	return nil, nil, true
}

// evictResponseCacheLocked makes room in responseCache by popping the
// insertion-order queue. Work per call is bounded (64 queue pops): if every
// candidate is a fresh in-flight entry, the map temporarily overflows by
// the in-flight count and drains within longPollWindow. Caller holds rc.mu.
func (rc *reverseConn) evictResponseCacheLocked(now time.Time) {
	for work := 0; len(rc.responseCache) >= maxProxyResponseCache && work < 64; work++ {
		if rc.responseOrderHead >= len(rc.responseOrder) {
			return
		}
		oldest := rc.responseOrder[rc.responseOrderHead]
		rc.responseOrder[rc.responseOrderHead] = 0
		rc.responseOrderHead++
		if rc.responseOrderHead == len(rc.responseOrder) {
			rc.responseOrder = rc.responseOrder[:0]
			rc.responseOrderHead = 0
		} else if rc.responseOrderHead > 4096 && rc.responseOrderHead*2 >= len(rc.responseOrder) {
			rc.responseOrder = append([]uint64(nil), rc.responseOrder[rc.responseOrderHead:]...)
			rc.responseOrderHead = 0
		}
		entry, ok := rc.responseCache[oldest]
		if !ok {
			continue // already consumed by its owner or a retry lookup
		}
		if !entry.ready && now.Before(entry.expires) {
			// Fresh in-flight: not evictable. Re-queue at the back and
			// stop this pass — later passes will find it expired or
			// finished.
			rc.responseOrder = append(rc.responseOrder, oldest)
			return
		}
		if !entry.ready {
			// The owner has passed its deadline: release parked waiters
			// so they fall through to ERR retry instead of blocking.
			if entry.done != nil {
				close(entry.done)
				entry.done = nil
			}
		}
		delete(rc.responseCache, oldest)
	}
}

// compactResponseOrderLocked also runs below the eviction threshold: TTL
// cleanup must not leave an ever-growing FIFO on quiet, long-lived tunnels.
func (rc *reverseConn) compactResponseOrderLocked() {
	if len(rc.responseCache) == 0 {
		rc.responseOrder = nil
		rc.responseOrderHead = 0
		return
	}
	seen := make(map[uint64]struct{}, len(rc.responseCache))
	order := rc.responseOrder[:0]
	for _, nonce := range rc.responseOrder[rc.responseOrderHead:] {
		if _, ok := rc.responseCache[nonce]; !ok {
			continue
		}
		if _, ok := seen[nonce]; ok {
			continue
		}
		seen[nonce] = struct{}{}
		order = append(order, nonce)
	}
	if cap(order) > 2*len(order)+64 {
		order = append([]uint64(nil), order...)
	}
	rc.responseOrder = order
	rc.responseOrderHead = 0
}

func (rc *reverseConn) materializeCachedResponseLocked(entry *cachedProxyResponse) []string {
	if entry == nil || !entry.ready {
		return nil
	}
	if entry.segments != nil {
		// Retained full-segment response (aread idempotency, audit F-4):
		// the drained chunk is not kept in outbound, so the entry itself
		// carries the byte-identical segment list for the retry window.
		out := make([]string, 0, 1+len(entry.segments))
		out = append(out, entry.writeStatus)
		out = append(out, cloneSegments(entry.segments)...)
		return out
	}
	out := []string{entry.writeStatus}
	if entry.readSeq != 0 {
		if retained, ok := rc.outbound[entry.readSeq]; ok {
			return append(out, cloneSegments(retained.segments)...)
		}
		// A later delivery may already have advanced readAck and released the
		// payload. Returning EMPTY is safe: the agent has written this sequence.
		if entry.readSeq <= rc.readAck {
			return append(out, "EMPTY")
		}
		return nil
	}
	if entry.readHead != "" {
		out = append(out, entry.readHead)
	}
	return out
}

// finishResponse publishes a response reserved by beginResponse.  It is safe
// to call exactly once for an owner.  rc.mu must not be held by the caller.
func (rc *reverseConn) finishResponse(nonce uint64, response []string, now time.Time) {
	rc.mu.Lock()
	entry, ok := rc.responseCache[nonce]
	if ok && !entry.ready {
		if len(response) > 0 {
			entry.writeStatus = response[0]
		}
		if len(response) > 1 {
			entry.readHead = response[1]
			if strings.HasPrefix(response[1], "DATA ") {
				entry.readSeq, _ = strconv.ParseUint(strings.TrimPrefix(response[1], "DATA "), 16, 64)
				entry.readHead = ""
			}
		}
		entry.ready = true
		entry.expires = now.Add(proxyResponseTTL)
		close(entry.done)
		entry.done = nil
	}
	rc.mu.Unlock()
}

// finishResponseSegments publishes an aread response reserved by
// beginResponse (audit F-4). Unlike the axchg path the drained chunk is
// not retained in outbound, so the segment list itself is cached and a
// legacy agent retrying the same nonce after a lost UDP response gets a
// byte-identical answer instead of a false replay rejection. Safe to call
// exactly once per owner; rc.mu must not be held by the caller.
func (rc *reverseConn) finishResponseSegments(nonce uint64, writeStatus string, segments []string, now time.Time) {
	rc.mu.Lock()
	entry, ok := rc.responseCache[nonce]
	if ok && !entry.ready {
		entry.writeStatus = writeStatus
		entry.segments = cloneSegments(segments)
		entry.ready = true
		entry.expires = now.Add(proxyResponseTTL)
		close(entry.done)
		entry.done = nil
	}
	rc.mu.Unlock()
}

// applyReadAck drops only chunks the agent has confirmed as written to its
// upstream target.  Chunks remain available across a lost DNS response.
// The ACK also completes a delivery+ack round-trip sample for the retained
// chunk it frees (O3), calibrating readRetransmitDelayLocked. rc.mu must be
// held by the caller.
func (rc *reverseConn) applyReadAck(ack uint64, now time.Time) {
	if ack <= rc.readAck {
		return
	}
	rc.readAck = ack
	freed := false
	for seq, retained := range rc.outbound {
		if seq <= ack {
			// The ACK proves the agent received the copy of this seq sent
			// at lastSent and had it written to the target by now: one
			// delivery+ack latency sample. Synthetic zero stamps (tests,
			// untracked entries) and backwards clocks are skipped.
			if !retained.lastSent.IsZero() {
				if sample := now.Sub(retained.lastSent); sample > 0 {
					rc.noteReadAckLatency(sample)
				}
			}
			rc.outboundPlainBytes -= retained.plainBytes
			delete(rc.outbound, seq)
			freed = true
		}
	}
	if rc.outboundPlainBytes < 0 {
		rc.outboundPlainBytes = 0
	}
	if freed {
		rc.opCond.Broadcast()
	}
}

// noteReadAckLatency folds one delivery+ack latency sample into the EWMA
// (RFC 6298 weighting). Caller must hold rc.mu.
func (rc *reverseConn) noteReadAckLatency(sample time.Duration) {
	if rc.readRTT == 0 {
		rc.readRTT = sample
		rc.readRTTVar = sample / 2
		return
	}
	diff := sample - rc.readRTT
	if diff < 0 {
		diff = -diff
	}
	rc.readRTTVar = (3*rc.readRTTVar + diff) / 4
	rc.readRTT = (7*rc.readRTT + sample) / 8
}

// readRetransmitDelayLocked is how long a retained outbound chunk must wait
// after its last delivery before a fresh poll may re-send it. Sized from the
// observed ACK latency so a slow-but-healthy pipeline (big reorder writes,
// slow target) does not look like loss; floored at readRetransmitMinDelay so
// the first re-send of a genuinely lost answer never races its own ACK.
// Caller must hold rc.mu.
func (rc *reverseConn) readRetransmitDelayLocked() time.Duration {
	delay := rc.readRTT + 4*rc.readRTTVar
	if delay < readRetransmitMinDelay {
		delay = readRetransmitMinDelay
	}
	if delay > readRetransmitMaxDelay {
		delay = readRetransmitMaxDelay
	}
	return delay
}

// retransmitReadyOldestLocked returns the oldest un-acked retained outbound
// chunk for re-delivery, but only once its retransmit timer has elapsed
// since the last delivery (O3). A retained chunk whose ACK is merely in
// flight must NOT be re-sent: the agent already has it and a re-send only
// double-counts the payload while wasting the round (see
// readRetransmitMinDelay). The oldest un-acked chunk is the only candidate:
// it is the gap that blocks the agent's reorder buffer, so re-sending any
// younger seq is pure duplication. Re-sending stamps lastSent so the next
// pass waits another full delay. Caller must hold rc.mu. Returns nil when
// nothing is re-send-worthy (no un-acked chunk, or the timer has not run).
func (rc *reverseConn) retransmitReadyOldestLocked(now time.Time) []string {
	var (
		seq    uint64
		retain outboundProxyResponse
		found  bool
	)
	for candidate, retained := range rc.outbound {
		if candidate <= rc.readAck {
			continue
		}
		if !found || candidate < seq {
			seq, retain, found = candidate, retained, true
		}
	}
	if !found {
		return nil
	}
	// Zero stamp = no send bookkeeping (synthetic entry): treat as ancient
	// and re-send immediately, matching pre-O3 semantics for direct tests.
	if !retain.lastSent.IsZero() {
		// Back off exponentially per delivery so a long outage re-sends at
		// a bounded rate instead of one copy per poll.
		delay := rc.readRetransmitDelayLocked()
		for i := 1; i < retain.sends; i++ {
			delay *= 2
			if delay >= readRetransmitMaxDelay {
				delay = readRetransmitMaxDelay
				break
			}
		}
		if now.Sub(retain.lastSent) < delay {
			return nil
		}
	}
	retain.lastSent = now
	retain.sends++
	rc.outbound[seq] = retain
	return retain.segments
}

func (rc *reverseConn) signalOpen(status byte) {
	rc.openOnce.Do(func() {
		rc.openStatus = status
		close(rc.openReady)
	})
}

// reverseState lives on Server when AllowProxy is true. Holds the rendezvous
// queues and the SOCKS5 TCP listener's state.
type reverseState struct {
	mu       sync.Mutex
	conns    map[string]*reverseConn // cid → conn (plus 3-hex v4 slot aliases)
	pending  []*reverseConn          // FIFO of cids awaiting an agent
	pendCids map[*reverseConn]string // reverse lookup
	slotSeq  uint32                  // next compact-wire slot candidate
	slotLive int                     // slot aliases currently in conns (capacity math)

	// Agent-initiated opens (rconnect, TIER F): opening dedups concurrent
	// rconnect queries per cid (at most one dial per cid), closedCids refuses
	// replays of finished/failed opens so a recycled QNAME can never resurrect
	// or re-dial a tunnel. Both guarded by mu.
	opening    map[string]*reverseOpenFlight
	closedCids map[string]time.Time

	maxBufCap      int
	maxConns       int
	watchdogWindow time.Duration
	socksLn        net.Listener
	logger         interface {
		Printf(format string, v ...interface{})
	}
	parentSrv    *Server
	shutdownCh   chan struct{}
	shutdownOnce sync.Once

	// agentReady is closed once the first apoll arrives, signalling
	// ServeSOCKS5 that it's safe to bind the operator-facing port. Until
	// this fires the SOCKS5 listener stays unbound and accepts no traffic.
	agentReady   chan struct{}
	agentReadyMu sync.Mutex // protects single close of agentReady
	knownAgents  map[string]time.Time

	// authFailLogMu + lastAuthFailLog rate-limit the diagnostic line we
	// emit on apoll authentication failures. A misconfigured agent (wrong
	// secret or huge clock drift) loops at ~1 apoll/sec; without rate
	// limiting we'd flood the server log. One line per source IP per minute
	// is enough for a human admin to notice.
	authFailLogMu   sync.Mutex
	lastAuthFailLog map[string]time.Time

	// Per-source-IP concurrent-connection cap on the SOCKS5 listener
	// (-socks-max-conn-per-ip): blunts drive-by abuse of an intentionally
	// open relay without touching the DNS hot path (own mutex).
	maxConnPerIP int
	perIPMu      sync.Mutex
	perIP        map[string]int
}

func newReverseState(maxBufCap, maxConns int, watchdog time.Duration, maxConnPerIP int, logger interface {
	Printf(format string, v ...interface{})
}) *reverseState {
	if maxBufCap <= 0 {
		maxBufCap = reverseMaxBufBytes
	}
	if maxConns <= 0 {
		maxConns = reverseMaxConn
	}
	if watchdog <= 0 {
		watchdog = reverseDefaultWatchdogWindow
	}
	return &reverseState{
		conns:           make(map[string]*reverseConn),
		pendCids:        make(map[*reverseConn]string),
		opening:         make(map[string]*reverseOpenFlight),
		closedCids:      make(map[string]time.Time),
		maxBufCap:       maxBufCap,
		maxConns:        maxConns,
		watchdogWindow:  watchdog,
		logger:          logger,
		shutdownCh:      make(chan struct{}),
		agentReady:      make(chan struct{}),
		knownAgents:     make(map[string]time.Time),
		lastAuthFailLog: make(map[string]time.Time),
		maxConnPerIP:    maxConnPerIP,
	}
}

// acquireConnPerIP reserves one concurrent-connection slot for ip under
// the configured cap. limit <= 0 means unlimited. The map is small (one
// entry per active SOCKS source IP) and touched only on accept/close.
func (r *reverseState) acquireConnPerIP(ip string, limit int) bool {
	if limit <= 0 {
		return true
	}
	r.perIPMu.Lock()
	defer r.perIPMu.Unlock()
	if r.perIP == nil {
		r.perIP = make(map[string]int)
	}
	if r.perIP[ip] >= limit {
		return false
	}
	r.perIP[ip]++
	return true
}

// releaseConnPerIP returns the slot reserved by acquireConnPerIP.
func (r *reverseState) releaseConnPerIP(ip string) {
	r.perIPMu.Lock()
	defer r.perIPMu.Unlock()
	if n := r.perIP[ip]; n <= 1 {
		delete(r.perIP, ip)
	} else {
		r.perIP[ip] = n - 1
	}
}

// logApollAuthFail emits one diagnostic line per source-IP per minute when
// an apoll fails authentication. The line tells the admin whether the
// failure is clock drift (then "fix NTP") or a real MAC mismatch (then
// "wrong -secret/-pass"). Without this distinction operators tend to
// re-check the secret first — a 5-minute debugging detour — when the real
// issue is the VPS clock has drifted.
func (r *reverseState) logApollAuthFail(client, timestamp string, now time.Time, logger interface {
	Printf(format string, v ...interface{})
}) {
	r.authFailLogMu.Lock()
	last := r.lastAuthFailLog[client]
	if now.Sub(last) < time.Minute {
		r.authFailLogMu.Unlock()
		return
	}
	r.lastAuthFailLog[client] = now
	r.authFailLogMu.Unlock()

	drift, ok := protocol.AuthDriftMinutes(timestamp, now)
	if !ok {
		logger.Printf("apoll auth fail from %s: malformed timestamp (agent corrupted query or wire-format mismatch)", client)
		return
	}
	absDrift := drift
	if absDrift < 0 {
		absDrift = -absDrift
	}
	if absDrift > protocol.VerifyAuthWindowMinutes {
		side := "agent clock is behind"
		if drift < 0 {
			side = "agent clock is ahead"
		}
		logger.Printf("apoll auth fail from %s: clock drift %+d min (window ±%d) — %s; run `sudo chronyc -a makestep` / `sudo ntpdate -u pool.ntp.org` on the side that's wrong",
			client, drift, protocol.VerifyAuthWindowMinutes, side)
		return
	}
	logger.Printf("apoll auth fail from %s: timestamp within ±%d min window so clocks are fine — check that agent's -pass matches server's -secret exactly",
		client, protocol.VerifyAuthWindowMinutes)
}

// noteAgent records a poll from an agent IP. Returns true on the first poll
// from this IP (used to decide whether to log "agent connected"). Also closes
// agentReady on the very first call from any agent.
func (r *reverseState) noteAgent(addr string) bool {
	now := time.Now()
	r.agentReadyMu.Lock()
	defer r.agentReadyMu.Unlock()
	_, known := r.knownAgents[addr]
	r.knownAgents[addr] = now
	if !known {
		select {
		case <-r.agentReady:
			// already closed
		default:
			close(r.agentReady)
		}
	}
	return !known
}

// --- SOCKS5 listener -------------------------------------------------------

// ServeSOCKS5 starts the operator-facing SOCKS5/TCP listener. Returns when the
// listener stops accepting (called by parent on shutdown). Authentication uses
// SOCKS5 username/password method (RFC 1929) with username = "gdns2tcp" and
// password = -secret, so only operators holding the secret can drive the
// tunnel even though the listener is exposed on a public port.
func (s *Server) ServeSOCKS5(addr string) error {
	if !s.allowProxy || s.reverse == nil {
		return errors.New("proxy is disabled")
	}
	// Fail-fast on obviously bad addresses so a typo doesn't get masked by
	// the wait-for-agent step below.
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("invalid -socks-listen %q: %w", addr, err)
	}
	authNote := "auth: user=gdns2tcp password=<-secret>"
	if s.socksNoAuth {
		authNote = "auth: none (-socks-no-auth)"
	}
	s.logger.Printf("SOCKS5 will bind to tcp://%s (%s) once an agent connects", addr, authNote)

	// Block until the first agent's apoll arrives. Without this the operator
	// would be able to dial SOCKS5 before any agent is around to service
	// CONNECT requests, which produces the misleading "socket error or
	// timeout" the operator sees in their proxychains output.
	select {
	case <-s.reverse.agentReady:
	case <-s.reverse.shutdownCh:
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("socks5 listen %s: %w", addr, err)
	}
	s.reverse.mu.Lock()
	s.reverse.socksLn = ln
	s.reverse.parentSrv = s
	s.reverse.mu.Unlock()
	s.logger.Printf("SOCKS5 listening on tcp://%s (%s)", addr, authNote)

	// Watchdog: if no inbound connection arrives within the window AND the
	// bind isn't loopback, surface a one-shot diagnostic. Most "the listener
	// is up but my proxychains times out" failures are a host firewall
	// dropping inbound TCP on the bind interface.
	var accepts atomic.Int64
	go s.runFirstAcceptWatchdog(addr, &accepts)

	var acceptBackoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.reverse.shutdownCh:
				return nil
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if acceptBackoff == 0 {
				acceptBackoff = 5 * time.Millisecond
			} else {
				acceptBackoff *= 2
			}
			if acceptBackoff > time.Second {
				acceptBackoff = time.Second
			}
			s.logger.Printf("socks5 accept error (retry in %v): %v", acceptBackoff, err)
			time.Sleep(acceptBackoff)
			continue
		}
		acceptBackoff = 0
		accepts.Add(1)
		go s.handleSOCKS5Operator(conn)
	}
}

// runFirstAcceptWatchdog logs a one-shot diagnostic if no inbound SOCKS5
// connections arrive within s.reverse.watchdogWindow. It is suppressed when
// the bind host is loopback (no firewall would block 127.0.0.1) and when the
// listener is taken down during shutdown.
func (s *Server) runFirstAcceptWatchdog(addr string, accepts *atomic.Int64) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	switch host {
	case "127.0.0.1", "::1", "localhost", "0.0.0.0", "":
		// 0.0.0.0/"" mean "all interfaces" — the operator picked broad bind
		// and we can't pin a specific iface to suggest, so skip the hint.
		if host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return
		}
	}
	timer := time.NewTimer(s.reverse.watchdogWindow)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.reverse.shutdownCh:
		return
	}
	if accepts.Load() > 0 {
		return
	}
	ifaceName := interfaceNameForIPv4(host)
	if ifaceName == "" {
		ifaceName = "<iface>"
	}
	s.logger.Printf(`WARNING: no SOCKS5 connections in %s on tcp://%s.
  The listener is up and an agent is connected — typical cause is a server
  firewall dropping inbound TCP. Quick checks:
    ss -tlnp | grep %s
    iptables -L INPUT -n -v | grep -E '%s|%s'
  From the operator host:
    nc -v %s %s
  If timeout — open the port on the bind interface, for example:
    sudo iptables -I INPUT -i %s -p tcp --dport %s -j ACCEPT`,
		s.reverse.watchdogWindow, addr,
		port,
		port, ifaceName,
		host, port,
		ifaceName, port)
}

// interfaceNameForIPv4 returns the OS-level interface name whose first IPv4
// matches `host`. Best-effort: returns "" if no match. Used purely for log
// hint construction in runFirstAcceptWatchdog.
func interfaceNameForIPv4(host string) string {
	want := net.ParseIP(host)
	if want == nil {
		return ""
	}
	want = want.To4()
	if want == nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil && v4.Equal(want) {
				return iface.Name
			}
		}
	}
	return ""
}

// HandleSOCKS5OperatorForTest exposes the per-connection SOCKS5 handler so
// integration tests in sibling packages can plug their own listener. Not part
// of the supported API surface.
func (s *Server) HandleSOCKS5OperatorForTest(conn net.Conn) {
	s.handleSOCKS5Operator(conn)
}

func (s *Server) handleSOCKS5Operator(conn net.Conn) {
	defer conn.Close()
	s.metrics.SOCKSConnections.Add(1)
	ip := clientID(conn.RemoteAddr())
	if !s.reverse.acquireConnPerIP(ip, s.reverse.maxConnPerIP) {
		s.logger.Printf("socks5 [E4c:per-ip-cap] connection cap (%d) reached for %s", s.reverse.maxConnPerIP, ip)
		return // deferred conn.Close runs; no SOCKS bytes are read
	}
	defer s.reverse.releaseConnPerIP(ip)
	tuneTCPConn(conn) // Шаг G: kill Nagle, arm keepalive
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if s.socksNoAuth {
		if err := socks5NoAuthSelect(conn); err != nil {
			s.logger.Printf("socks5 method-select %s: %v", conn.RemoteAddr(), err)
			return
		}
	} else if err := socks5Authenticate(conn, s.secret); err != nil {
		s.metrics.SOCKSAuthFails.Add(1)
		s.logger.Printf("socks5 auth failed %s: %v", conn.RemoteAddr(), err)
		return
	}
	target, err := socks5ReadConnect(conn)
	if err != nil {
		_ = socks5WriteReply(conn, 0x01)
		s.logger.Printf("socks5 connect parse %s: %v", conn.RemoteAddr(), err)
		return
	}
	if len(target) > 145 {
		_ = socks5WriteReply(conn, 0x01)
		s.logger.Printf("socks5 target too long for DNS encoding (%d bytes): %s", len(target), conn.RemoteAddr())
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	cid, rc, err := s.reverseEnqueueOpen(target, conn)
	if err != nil {
		_ = socks5WriteReply(conn, 0x05) // connection refused
		s.logger.Printf("socks5 enqueue %s→%s: %v", conn.RemoteAddr(), target, err)
		return
	}
	status := s.waitReverseOpen(cid, rc)
	if status != 0x00 {
		_ = socks5WriteReply(conn, status)
		s.reverseCloseConn(cid, rc, fmt.Sprintf("agent target dial status %#x", status))
		return
	}
	if err := socks5WriteReply(conn, status); err != nil {
		s.reverseCloseConn(cid, rc, "socks5 reply write: "+err.Error())
		return
	}
	s.logger.Printf("socks5 open cid=%s op=%s target=%s", cid, conn.RemoteAddr(), target)

	// Pump local socket → opToAgent buffer. The aread handler drains it.
	s.reversePumpOperator(cid, rc)
}

// waitReverseOpen waits until an agent has either completed its local target
// dial (aopen), a legacy agent has picked up the CID, or the lease/dial window
// expires.  SOCKS5 CONNECT must not advertise success before this point.
func (s *Server) waitReverseOpen(cid string, rc *reverseConn) byte {
	timer := time.NewTimer(reverseOpenTimeout)
	defer timer.Stop()
	select {
	case <-rc.openReady:
		return rc.openStatus
	case <-timer.C:
		return 0x04 // host unreachable / target did not answer in time
	case <-s.reverse.shutdownCh:
		return 0x01
	}
}

// reverseEnqueueOpen allocates a cid + state and places it in the pending
// queue. The next apoll request hands it off to an agent.
func (s *Server) reverseEnqueueOpen(target string, op net.Conn) (string, *reverseConn, error) {
	s.reverse.mu.Lock()
	defer s.reverse.mu.Unlock()
	// conns also holds one compact-wire slot alias per bound tunnel; count
	// real tunnels only for the capacity gate.
	if len(s.reverse.conns)-s.reverse.slotLive >= s.reverse.maxConns {
		return "", nil, errors.New("server at capacity")
	}
	cid, err := gproxy.NewCID()
	if err != nil {
		return "", nil, err
	}
	aead, err := gproxy.SessionAEAD(s.secret, cid)
	if err != nil {
		return "", nil, err
	}
	compressor, err := gproxy.GetCompressor()
	if err != nil {
		return "", nil, err
	}
	rc := &reverseConn{
		target:     target,
		operator:   op,
		aead:       aead,
		sessionKey: protocol.DeriveSessionKey(s.secret, cid),
		expires:    time.Now().Add(reverseTTL),
		openReady:  make(chan struct{}),
		openStatus: 0x01, // general failure until an agent proves otherwise
		outbound:   make(map[uint64]outboundProxyResponse),
		cid:        cid,
	}
	rc.opCond = sync.NewCond(&rc.mu)
	rc.codec.Store(compressor)
	s.reverse.conns[cid] = rc
	s.reverse.pending = append(s.reverse.pending, rc)
	s.reverse.pendCids[rc] = cid
	s.metrics.TunnelsOpened.Add(1)
	return cid, rc, nil
}

// reversePumpOperator copies the operator's TCP bytes into opToAgent. Pauses
// when the buffer is at cap; resumes after the agent's aread drains it.
func (s *Server) reversePumpOperator(cid string, rc *reverseConn) {
	defer func() {
		if r := recover(); r != nil {
			s.reverse.logger.Printf("reversePumpOperator panic cid=%s: %v", cid, r)
			s.reverseCloseConn(cid, rc, fmt.Sprintf("pump panic: %v", r))
		}
	}()
	readSize := 32768
	if s.reverse.maxBufCap < readSize {
		readSize = s.reverse.maxBufCap
	}
	if readSize < 1 {
		readSize = 1
	}
	// Never read a chunk that can never fit into opToAgent.  Previously a
	// valid small -proxy-buf-bytes value made the first Read block forever on
	// opCond while the agent had no bytes it could drain.
	buf := make([]byte, readSize)
	for {
		n, err := rc.operator.Read(buf)
		if n > 0 {
			rc.mu.Lock()
			for !rc.opClosed && !rc.agentClosed && rc.opToAgent.Len()+rc.outboundPlainBytes+rc.outboundReservedBytes+n > s.reverse.maxBufCap {
				rc.opCond.Wait()
			}
			if rc.opClosed || rc.agentClosed {
				rc.mu.Unlock()
				s.reverseCloseConn(cid, rc, "tunnel closed during operator pump")
				return
			}
			rc.opToAgent.Write(buf[:n])
			rc.lastPayloadTime.Store(time.Now().UnixNano())
			rc.expires = time.Now().Add(reverseTTL)
			rc.signalReadersForBufferLocked()
			rc.mu.Unlock()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.reverseHalfCloseOp(cid, rc)
				// Operator half-close is a write-side EOF only. The target's
				// remaining response flows back through awrite until the agent
				// ends the tunnel (aclose, or the idle TTL reap marks the cid
				// closed) — reverseCloseConn closes rc.operator there. Park
				// until then: returning immediately made
				// handleSOCKS5Operator's deferred conn.Close() fire on a socket
				// the target's reply still needed ("operator write: writev …
				// use of closed network connection" → the client received zero
				// bytes of a complete response).
				s.reverseAwaitAgentClose(cid, rc)
			} else {
				s.reverseCloseConn(cid, rc, "operator error: "+err.Error())
			}
			return
		}
	}
}

// reverseHalfCloseOp marks the operator's write direction as finished
// (opClosed) without tearing down the full tunnel. The agent can still
// send response data via awrite; it will learn about operator EOF when
// aread drains the remaining buffer and returns CLOSED.
func (s *Server) reverseHalfCloseOp(cid string, rc *reverseConn) {
	rc.mu.Lock()
	if !rc.opClosed {
		rc.opClosed = true
		rc.opCond.Broadcast()
		rc.signalReadersForBufferLocked()
	}
	rc.mu.Unlock()
	s.logger.Printf("reverse half-close op cid=%s", cid)
}

// reverseHalfCloseWait bounds idle time after half-close on the SOCKS
// handler; successful payload delivery and pending bytes extend it. The agent ending the tunnel (aclose) or the idle TTL reap is
// the normal wake-up; the window only matters for an agent that vanishes
// without aclose. Package variable so tests can shorten it.
var reverseHalfCloseWait = 30 * time.Second

// reverseAwaitAgentClose parks the SOCKS handler after the operator has
// half-closed its write side (EOF on the operator socket). The tunnel
// stays half-open: the agent still drains opToAgent, the target still
// replies, and awrite still writes to the still-open operator socket.
// The park ends when the tunnel ends — aclose or the idle TTL reap marks
// agentClosed and reverseCloseConn closes rc.operator — or when
// reverseHalfCloseWait of actual idle time elapses, whichever comes first. Without this park
// handleSOCKS5Operator's deferred conn.Close() fired immediately on EOF
// and every reply sent after the half-close was lost ("operator write:
// use of closed network connection" → the client received zero bytes of
// a complete response).
func (s *Server) reverseAwaitAgentClose(cid string, rc *reverseConn) {
	rc.mu.Lock()
	if rc.agentClosed {
		rc.mu.Unlock()
		return
	}
	rc.tunnelEndOnce.Do(func() { rc.tunnelEnd = make(chan struct{}) })
	end := rc.tunnelEnd
	rc.mu.Unlock()

	started := time.Now()
	timer := time.NewTimer(reverseHalfCloseWait)
	defer timer.Stop()
	for {
		select {
		case <-end:
			return
		case <-timer.C:
			remaining := rc.halfCloseRemaining(started, time.Now(), reverseHalfCloseWait)
			if remaining <= 0 {
				return
			}
			timer.Reset(remaining)
		}
	}
}

// halfCloseRemaining separates the idle decision from timers so activity
// beyond the production 30-second window can be tested with a logical clock.
func (rc *reverseConn) halfCloseRemaining(started, now time.Time, idle time.Duration) time.Duration {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.agentClosed {
		return 0
	}
	if rc.opToAgent.Len() > 0 || len(rc.outbound) > 0 || rc.outboundInFlight > 0 || len(rc.oooWrite) > 0 || rc.operatorWritesInFlight.Load() > 0 {
		return idle
	}
	last := started
	if stamp := rc.lastPayloadTime.Load(); stamp > last.UnixNano() {
		last = time.Unix(0, stamp)
	}
	return idle - now.Sub(last)
}

// reverseCloseConn marks the tunnel as closed from one side and removes it
// from the server-wide indexes. The agent learns via subsequent aread/axchg
// returning CLOSED for an unknown cid; aclose remains idempotent.
func (s *Server) reverseCloseConn(cid string, rc *reverseConn, reason string) {
	if rc == nil {
		return
	}
	// Keep reverseState -> reverseConn as the single lock ordering.  Poll and
	// aopen inspect pending state under reverseState.mu and then rc.mu; taking
	// rc.mu first here used to permit a shutdown/lease deadlock.
	if s.reverse != nil {
		s.reverse.mu.Lock()
		cid = s.reverse.removeConnLocked(cid, rc)
		s.reverse.noteClosedLocked(rc)
		s.reverse.mu.Unlock()
	}
	closedNow := false
	rc.mu.Lock()
	if !rc.opClosed || !rc.agentClosed {
		rc.opClosed = true
		rc.agentClosed = true
		_ = rc.operator.Close()
		rc.opCond.Broadcast()
		rc.closeAllReadersLocked() // Шаг C: unblock every parked long-poll
		// Wake reverseAwaitAgentClose: the SOCKS handler parks here after
		// the operator half-closed so the target's remaining reply can
		// flow back before the socket goes away. Guarded by the same
		// once-per-close condition above, so the channel is closed exactly
		// once under rc.mu — a handler that already read the channel under
		// rc.mu released the lock before parking on it.
		if rc.tunnelEnd != nil {
			close(rc.tunnelEnd)
		}
		closedNow = true
	}
	rc.mu.Unlock()
	if closedNow {
		s.metrics.TunnelsClosed.Add(1)
		s.logger.Printf("reverse close cid=%s (%s)", cid, reason)
	}
}

// removeConnLocked drops rc from every reverseState index. Caller must hold
// reverseState.mu. Returns a printable cid, looking it up from rc when the
// caller only had a pointer.
func (r *reverseState) removeConnLocked(cid string, rc *reverseConn) string {
	if cid == "" || cid == "?" {
		if known, ok := r.pendCids[rc]; ok {
			cid = known
		}
	}
	cidFound := false
	if cid != "" && cid != "?" {
		if r.conns[cid] == rc {
			delete(r.conns, cid)
			cidFound = true
		}
	}
	// A tunnel can be registered under more than one key at once (the full
	// cid AND its compact-wire slot alias), and an agent v4/v5 aclose may
	// address it by the slot. Only sweeping the addressed key used to leave
	// the dead reverseConn reachable under the OTHER key — from there its
	// dictDone/dictFP/expires state kept answering as if the tunnel lived,
	// and a aopen re-run could even hand the dead rc a fresh slot. Sweep
	// every entry pointing at this rc, not just the addressed one.
	for known, c := range r.conns {
		if c != rc {
			continue
		}
		delete(r.conns, known)
		if !cidFound && (cid == "" || cid == "?") {
			cid = known
			cidFound = true
		}
	}
	if known, ok := r.pendCids[rc]; ok {
		if cid == "" || cid == "?" {
			cid = known
		}
		delete(r.pendCids, rc)
	}
	// Drop the compact-wire slot alias entry too — it maps to the same
	// reverseConn and must not resolve to a closed tunnel after this call.
	if rc.slot != "" {
		if r.conns[rc.slot] == rc {
			delete(r.conns, rc.slot)
		}
		rc.slot = ""
		r.slotLive--
	}
	for i, pending := range r.pending {
		if pending == rc {
			last := len(r.pending) - 1
			r.pending[i] = r.pending[last]
			r.pending[last] = nil
			r.pending = r.pending[:last]
			break
		}
	}
	if cid == "" {
		return "?"
	}
	return cid
}

// isWireMarker reports whether an aopen payload's trailing label asks for
// the compact-wire (v4+) slot alias. v5 peers repeat the request with their
// own marker; the reply contract is identical.
func isWireMarker(s string) bool {
	return s == "v4" || s == "v5"
}

// connSlotPool is the compact-wire slot space: gproxy.WireSlotLabelLen
// lowercase hex chars. Slots are only aliases for live tunnels — the pool
// has to exceed maxConns (tens), 4096 leaves room for rolling reuse.
const connSlotPool = 1 << (4 * gproxy.WireSlotLabelLen)

// allocSlotLocked registers (or returns the already-registered) compact-wire
// slot alias for rc. The alias lands in r.conns as a second key mapping to
// the same reverseConn, so every lookup path works unchanged; removeConnLocked
// drops it alongside the cid entry. Allocation is sequential and skips busy
// labels, so no agent-side randomness or collision handling is needed. Must
// be called with r.mu held. Returns "" when the pool is exhausted — callers
// keep using the full cid (a graceful no-op downgrade).
func (r *reverseState) allocSlotLocked(rc *reverseConn) string {
	if rc.slot != "" {
		return rc.slot
	}
	for i := 0; i < connSlotPool; i++ {
		n := r.slotSeq
		r.slotSeq++
		if r.slotSeq >= connSlotPool {
			r.slotSeq = 0
		}
		slot := fmt.Sprintf("%0*x", gproxy.WireSlotLabelLen, n)
		if _, busy := r.conns[slot]; busy {
			continue
		}
		r.conns[slot] = rc
		rc.slot = slot
		r.slotLive++
		return slot
	}
	return ""
}

// --- Agent DNS endpoints ---------------------------------------------------

// apoll: agent asks "any new tunnels?".  Modern agents include one unique
// poll ID in the authenticated payload.  The server leases (rather than
// removes) a CID and repeats the same OPEN for a retry of that poll ID.  A
// lease without aopen expires and another agent can pick it up.  Empty-payload
// apoll remains the legacy wire format for existing agents.
//
// The agent's source IP is recorded so the server can (1) log a single
// "agent connected" line per new agent and (2) signal ServeSOCKS5 to bind
// only after at least one agent is around to handle CONNECT requests.
func (s *Server) proxyAgentPoll(args []string, now time.Time, client string) (response []string) {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "apoll", payload, ts, mac, now) {
		s.reverse.logApollAuthFail(client, ts, now, s.logger)
		return []string{proxyAuthFailResponse}
	}
	if s.reverse.noteAgent(client) {
		s.logger.Printf("agent connected from %s (first apoll)", client)
	}
	if len(payload) > 2 {
		return []string{"ERR malformed"}
	}
	pollID := ""
	protocolVersion := byte(1)
	if len(payload) >= 1 {
		pollID = toLowerFast(payload[0])
		if !validPollID(pollID) {
			return []string{"ERR bad poll"}
		}
	}
	if len(payload) == 2 {
		vtag := toLowerFast(payload[1])
		if vtag != "v2" && vtag != "v3" && vtag != "v4" && vtag != "v5" {
			return []string{"ERR malformed"}
		}
		protocolVersion = 2
		if vtag == "v3" || vtag == "v4" || vtag == "v5" {
			// v3 introduced the rewritten EMPTY/OPEN prefixes; v4 (compact
			// wire) keeps the same framing and only adds the slot alias to
			// the aopen reply (see aopenReply); v5 adds the adict transport
			// for per-stream dictionaries (A5) on top of v4.
			protocolVersion = 3
			if vtag == "v4" || vtag == "v5" {
				protocolVersion = 4
				if vtag == "v5" {
					protocolVersion = 5
				}
			}
			prefix := "V3 "
			if vtag == "v4" {
				prefix = "V4 "
			}
			if vtag == "v5" {
				prefix = "V5 "
			}
			defer func() {
				if len(response) > 0 && (response[0] == "EMPTY" || strings.HasPrefix(response[0], "OPEN ")) {
					response[0] = prefix + response[0]
				}
			}()
		}
	}

	for {
		s.reverse.mu.Lock()
		if len(s.reverse.pending) == 0 {
			s.reverse.mu.Unlock()
			return []string{"EMPTY"}
		}
		if pollID != "" {
			for _, rc := range s.reverse.pending {
				cid := s.reverse.pendCids[rc]
				if cid == "" || s.reverse.conns[cid] != rc {
					continue
				}
				rc.mu.Lock()
				if rc.leaseID == pollID {
					rc.leaseExpires = now.Add(reverseLeaseTTL)
					if protocolVersion > rc.leaseVersion {
						rc.leaseVersion = protocolVersion
					}
					rc.mu.Unlock()
					s.reverse.mu.Unlock()
					return []string{"OPEN " + cid + " " + dnshelpers.B32LowerNoPad.EncodeToString([]byte(rc.target))}
				}
				if rc.leaseID == "" || !now.Before(rc.leaseExpires) {
					rc.leaseID = pollID
					rc.leaseExpires = now.Add(reverseLeaseTTL)
					rc.leaseModern = true
					rc.leaseVersion = protocolVersion
					rc.mu.Unlock()
					s.reverse.mu.Unlock()
					return []string{"OPEN " + cid + " " + dnshelpers.B32LowerNoPad.EncodeToString([]byte(rc.target))}
				}
				rc.mu.Unlock()
			}
			s.reverse.mu.Unlock()
			return []string{"EMPTY"}
		}

		// Legacy behavior: remove the pending entry at pickup and allow the
		// SOCKS handler to proceed.  New agents never use this branch.
		rc := s.reverse.pending[0]
		s.reverse.pending = s.reverse.pending[1:]
		cid := s.reverse.pendCids[rc]
		delete(s.reverse.pendCids, rc)
		_, live := s.reverse.conns[cid]
		s.reverse.mu.Unlock()
		if !live || cid == "" {
			continue
		}
		rc.signalOpen(0x00)
		targetB32 := dnshelpers.B32LowerNoPad.EncodeToString([]byte(rc.target))
		return []string{"OPEN " + cid + " " + targetB32}
	}
}

func validPollID(value string) bool {
	if len(value) != 16 {
		return false
	}
	for _, c := range value {
		if (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// aopen is the modern lease acknowledgement.  It is authenticated with the
// regular command HMAC because no tunnel traffic may flow until the target
// dial result is known.
//
// Wire: cid . pollID . status . timestamp . token . aopen . domain
// status is ok, refused, unreachable, or timeout.
func (s *Server) proxyAgentOpen(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "aopen", payload, ts, mac, now) {
		return []string{proxyAuthFailResponse}
	}
	if len(payload) != 3 && !(len(payload) == 4 && isWireMarker(toLowerFast(payload[3]))) {
		return []string{"ERR malformed"}
	}
	wireV4 := len(payload) == 4
	cid := toLowerFast(payload[0])
	pollID := toLowerFast(payload[1])
	if !gproxy.ValidCID(cid) || !validPollID(pollID) {
		return []string{"ERR malformed"}
	}
	statusStr := toLowerFast(payload[2])
	status := map[string]byte{
		"ok":          0x00,
		"refused":     0x05,
		"unreachable": 0x04,
		"timeout":     0x06,
	}[statusStr]
	if status == 0 && statusStr != "ok" {
		return []string{"ERR malformed"}
	}

	s.reverse.mu.Lock()
	rc, exists := s.reverse.conns[cid]
	if !exists {
		s.reverse.mu.Unlock()
		return []string{"OK"}
	}
	rc.mu.Lock()
	if rc.openPollID == pollID && rc.openStatus == status {
		rc.mu.Unlock()
		s.reverse.mu.Unlock()
		return s.aopenReply(wireV4, rc)
	}
	if !rc.leaseModern || rc.leaseID != pollID || !now.Before(rc.leaseExpires) {
		rc.mu.Unlock()
		s.reverse.mu.Unlock()
		return []string{"ERR lease"}
	}
	rc.leaseID = ""
	rc.leaseExpires = time.Time{}
	rc.leaseModern = false
	rc.openPollID = pollID
	rc.openStatus = status
	if status == 0x00 {
		// The lease has become an active tunnel.  It must no longer be
		// eligible for any other agent's poll.
		for i, pending := range s.reverse.pending {
			if pending == rc {
				last := len(s.reverse.pending) - 1
				s.reverse.pending[i] = s.reverse.pending[last]
				s.reverse.pending[last] = nil
				s.reverse.pending = s.reverse.pending[:last]
				break
			}
		}
		delete(s.reverse.pendCids, rc)
	}
	rc.mu.Unlock()
	s.reverse.mu.Unlock()

	rc.signalOpen(status)
	if status != 0x00 {
		s.reverseCloseConn(cid, rc, "agent target dial failed")
		return []string{"OK"}
	}
	return s.aopenReply(wireV4, rc)
}

// aopenReply builds the aopen reply, appending the tunnel's compact-wire
// (v4) slot alias when the agent asked for one (4th payload label "v4").
// Allocation is idempotent, so a aopen retransmit gets the same slot back;
// when the slot pool is exhausted the reply is plain "OK" and the agent
// keeps addressing the tunnel by its full cid — a graceful no-op.
func (s *Server) aopenReply(wireV4 bool, rc *reverseConn) []string {
	if !wireV4 || rc == nil {
		return []string{"OK"}
	}
	s.reverse.mu.Lock()
	slot := s.reverse.allocSlotLocked(rc)
	s.reverse.mu.Unlock()
	if slot == "" {
		return []string{"OK"}
	}
	return []string{"OK " + slot}
}

// astatus resolves an ambiguous aopen timeout without mutating tunnel state.
// New agents negotiate this command through apoll's v2 marker; v1 agents keep
// the original aopen-only flow for rolling compatibility.
func (s *Server) proxyAgentStatus(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "astatus", payload, ts, mac, now) || len(payload) != 2 {
		return []string{proxyAuthFailResponse}
	}
	cid := toLowerFast(payload[0])
	pollID := toLowerFast(payload[1])
	if !gproxy.ValidCID(cid) || !validPollID(pollID) {
		return []string{"CLOSED"}
	}
	s.reverse.mu.Lock()
	rc := s.reverse.conns[cid]
	if rc == nil {
		s.reverse.mu.Unlock()
		return []string{"CLOSED"}
	}
	rc.mu.Lock()
	state := "CLOSED"
	switch {
	case rc.openPollID == pollID && rc.openStatus == 0x00:
		state = "OPEN"
	case rc.leaseVersion >= 2 && rc.leaseID == pollID && now.Before(rc.leaseExpires):
		state = "PENDING"
	}
	rc.mu.Unlock()
	s.reverse.mu.Unlock()
	return []string{state}
}

// pickReadPackLocked (A4c) sizes one downlink chunk: maxRead is the
// seal-input cap of one response (encoded bytes, flag byte included — the
// same budget semantics as the agent's pickWriteChunkLen), and the
// PLAINTEXT taken grows past the historical maxRead-1 baseline whenever the
// codec can squeeze the difference — the exact mirror of the uplink
// packing, so both directions fill the wire instead of leaving budget
// unused. Probes run against a peek of the drain buffer (race-free:
// producers need rc.mu too), growth is capped at 4x so a pathological
// ratio cannot pin rc.mu on a huge Encode, and the fitted ratio is cached
// on the conn to bootstrap the next chunk. Must be called with rc.mu held;
// returns how many plaintext bytes to consume.
func (rc *reverseConn) pickReadPackLocked(maxRead int) int {
	// Raw pass-through falls back to maxRead-1 plaintext (1 flag byte),
	// byte-for-byte the pre-A4c take.
	peek := rc.opToAgent.Bytes()
	if growth := 4 * (maxRead - 1); len(peek) > growth {
		peek = peek[:growth]
	}
	take, hint := gproxy.PickWriteChunkLen(rc.codec.Load(), peek, maxRead, rc.readRatioHint)
	rc.readRatioHint = hint
	if take < 1 {
		take = 1
	}
	if take > rc.opToAgent.Len() {
		take = rc.opToAgent.Len()
	}
	return take
}

// aread: agent fetches operator-to-target bytes for cid. Returns
// "DATA <seq>" + base64 ciphertext chunks, or "EMPTY", or "CLOSED".
//
// Wire (post-session-MAC cutover):
//
//	cid . nonce . ["x-tcp"] . smac . aread . domain
func (s *Server) proxyAgentRead(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) < 3 || len(args) > 4 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	nonce, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad nonce"}
	}
	smac := args[len(args)-1]
	maxRead := gproxy.MaxReadBytes
	if len(args) == 4 {
		if !strings.EqualFold(args[2], gproxy.AxchgTCPMarker) && !strings.EqualFold(args[2], "tcp") {
			return []string{"ERR malformed"}
		}
		maxRead = gproxy.MaxReadBytesTCP
	}

	s.reverse.mu.Lock()
	rc, ok := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if !ok {
		return []string{"CLOSED"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "aread", nonce, smac) {
		return []string{proxyAuthFailResponse}
	}

	// Retry idempotency (audit F-4): a legacy agent resends the exact same
	// nonce after a lost UDP response. The response cache returns the
	// byte-identical segments; an in-flight duplicate waits like axchg
	// instead of racing into a false replay rejection.
	rc.mu.Lock()
	cached, wait, owner := rc.beginResponse(nonce, now)
	if cached != nil {
		rc.mu.Unlock()
		return cached
	}
	if wait != nil {
		rc.mu.Unlock()
		timer := time.NewTimer(longPollWindow + time.Second)
		select {
		case <-wait:
			timer.Stop()
			rc.mu.Lock()
			entry := rc.responseCache[nonce]
			if out := rc.materializeCachedResponseLocked(entry); out != nil {
				rc.mu.Unlock()
				return out
			}
			rc.mu.Unlock()
			return []string{"ERR retry"}
		case <-timer.C:
			return []string{"ERR retry"}
		}
	}
	if !owner {
		rc.mu.Unlock()
		return []string{proxyAuthFailResponse}
	}
	duplicateNonce := !rc.acceptNonce(nonce)
	rc.mu.Unlock()
	if duplicateNonce {
		s.metrics.NonceReplays.Add(1)
	}

	// A duplicate nonce whose cache entry was already evicted re-answers
	// idempotently instead of a false replay rejection (audit F-4): aread
	// has no outbound retention to re-deliver from, so EMPTY (or CLOSED)
	// is the safe answer, matching the axchg re-apply-without-new-drain rule.
	if duplicateNonce {
		rc.mu.Lock()
		isClosed := rc.readEOFReadyLocked()
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		out := []string{"EMPTY"}
		if isClosed {
			out[0] = "CLOSED"
		}
		rc.finishResponseSegments(nonce, out[0], nil, now)
		return out
	}

	rc.mu.Lock()
	bufEmpty := rc.opToAgent.Len() == 0
	rc.mu.Unlock()
	if bufEmpty {
		rc.awaitReadData(longPollWindow) // Шаг C
	}

	rc.mu.Lock()
	if rc.opToAgent.Len() == 0 {
		isClosed := rc.readEOFReadyLocked()
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		if isClosed {
			out := []string{"CLOSED"}
			rc.finishResponseSegments(nonce, out[0], nil, now)
			return out
		}
		out := []string{"WAIT"}
		rc.finishResponseSegments(nonce, out[0], nil, now)
		return out
	}
	// A4c (downlink packing): the fixed historical cap spent the whole TXT
	// budget on raw-shaped plaintext; the packer instead grows the read
	// past maxRead-1 whenever the codec can squeeze it (factor 4 ceiling),
	// so the SEALED payload still fits the response budget exactly as
	// before while each round carries compression-ratio-times the bytes.
	take := rc.pickReadPackLocked(maxRead)
	rawBuf := gproxy.GetBuf(take)
	// defer rather than eager release so a panic in compressor.Encode or
	// SealChunkTo does not leak the pooled buffer.
	defer gproxy.PutBuf(rawBuf)
	_, _ = rc.opToAgent.Read(*rawBuf)
	rc.seqOpToA++
	seq := rc.seqOpToA
	rc.outboundInFlight++
	rc.outboundReservedBytes += take
	rc.expires = now.Add(reverseTTL)
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		rc.outboundInFlight--
		rc.outboundReservedBytes -= take
		rc.opCond.Broadcast()
		rc.mu.Unlock()
	}()

	plaintext := rc.codec.Load().Encode(*rawBuf)
	// Seal into a pooled dst buffer; base64.EncodeToString below allocates
	// its own string, so b64 does not reference the pool buffer once
	// EncodeToString returns; the defer releases the scratch on all paths.
	ctBufPtr := gproxy.GetBuf(len(plaintext) + 16)
	defer gproxy.PutBuf(ctBufPtr)
	ct := gproxy.SealChunkTo((*ctBufPtr)[:0], rc.aead, gproxy.DirServerToClient, seq, plaintext)
	b64 := base64.StdEncoding.EncodeToString(ct)
	out := []string{"DATA " + strconv.FormatUint(seq, 16)}
	out = append(out, codec.ChunkString(b64, codec.TXTChunkSize)...)
	rc.finishResponseSegments(nonce, out[0], out[1:], now)
	return out
}

// adict (A5): agent ships a slice of its per-stream raw-content dictionary.
//
// Wire:
//
//	cid|slot . nonce . total . offset . fp . frag1 . frag2 ... . smac . adict . domain
//
// Fragments are AEAD-sealed (DirClientToServer, nonce is the seal counter)
// and carry an explicit byte offset, so retransmits are byte-idempotent and
// out-of-order arrival just fills the coverage map. The fp label (8 hex, see
// gproxy.AdictFPLabel) is the ship's ownership key: the first fragment SETS
// the expected fingerprint and any later fragment disagreeing with it is a
// foreign dictionary (e.g. late fragments of a stream whose wire slot got
// recycled) — it is rejected before a single byte lands, so fragments of two
// dictionaries can never mix into one reassembly buffer even on
// non-overlapping offsets.
//
// Replies: "OK" while reassembly is incomplete; "DONE <fp>" once the codec
// is INSTALLED (also to late duplicates) — the agent arms 0x03 emission only
// on this and only after matching fingerprints; "GONE" when the tunnel is
// unknown (the old ambiguous "OK" here let the agent arm against a decoder
// that never installed anything); "ERR dict" on policy (foreign fragment,
// fingerprint disagreement at install). Unknown tunnels answer GONE — the
// same teardown race as aclose, the agent's retry policy treats any non-OK
// as abort-and-keep-shared-codec, which is always safe.
func (s *Server) proxyAgentDict(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) < 7 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	nonce, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad nonce"}
	}
	total, err := strconv.ParseUint(args[2], 16, 32)
	if err != nil || total == 0 || total > gproxy.StreamDictMaxBytes {
		return []string{"ERR bad total"}
	}
	offset, err := strconv.ParseUint(args[3], 16, 32)
	if err != nil || offset >= total {
		return []string{"ERR bad offset"}
	}
	fpVal, err := strconv.ParseUint(args[4], 16, 32)
	if err != nil {
		return []string{"ERR bad fp"}
	}
	fp := uint32(fpVal)
	dataLabels := args[5 : len(args)-1]
	smac := args[len(args)-1]

	s.reverse.mu.Lock()
	rc, ok := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if !ok {
		return []string{"GONE"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "adict", nonce, smac) {
		return []string{proxyAuthFailResponse}
	}

	encoded := strings.Join(dataLabels, "")
	ciphertext, err := dnshelpers.B32DecodeAny(encoded)
	if err != nil {
		return []string{"ERR " + err.Error()}
	}
	ptBufPtr := gproxy.GetBuf(len(ciphertext))
	plaintext, err := gproxy.OpenChunkTo((*ptBufPtr)[:0], rc.aead, gproxy.DirClientToServer, nonce, ciphertext)
	if err != nil {
		gproxy.PutBuf(ptBufPtr)
		return []string{"ERR open"}
	}
	// The pooled buffer is returned to the pool ONLY after the verified
	// bytes have left it. plaintext IMMUTABLY aliases ptBufPtr's backing
	// array (aead.Open(dst[:0])), while dictBuf keeps those bytes alive for
	// the whole (possibly many-query) ship — so an early PutBuf would let
	// any concurrent handler's GetBuf paint over the dictionary being
	// assembled. That is a SILENT corruption: coverage map claims the
	// range, no byte-overbyte conflict fires (the foreign bytes land in a
	// pooled buffer, not via reassembly), AEAD verified at insert time (but
	// verified BEFORE the scribble) — yet the installed dictionary ends up
	// being a hardware-store of someone else's ciphertext. This aliasing is
	// exactly the root wave6's "assembled fp != announced fp" hybrids kept
	// pointing at. Clone unconditionally: 64-256B per fragment against the
	// cost of a poisoned stream.
	fragBytes := bytes.Clone(plaintext)
	gproxy.PutBuf(ptBufPtr)
	if offset+uint64(len(fragBytes)) > total {
		return []string{"ERR bad offset"}
	}

	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.dictDone {
		rc.expires = now.Add(reverseTTL)
		if fp != 0 && fp != rc.dictFP {
			s.logger.Printf("adict dict conflict cid=%s off=%d: foreign duplicate after install (fp=%08x want=%08x)", cid, offset, fp, rc.dictFP)
			return []string{"ERR dict"}
		}
		return []string{fmt.Sprintf("DONE %08x", rc.dictFP)}
	}
	// Ownership key: the first fragment to land SETS the expected
	// fingerprint; anything disagreeing is a fragment of another
	// dictionary (recycled wire slot, confused retransmit) and must never
	// contribute bytes — this catches the mixing even when the foreign
	// fragments land on UNCOVERED offsets (no byte-overwrite would occur).
	if rc.dictTargetFP == 0 {
		rc.dictTargetFP = fp
	} else if fp != 0 && fp != rc.dictTargetFP {
		s.logger.Printf("adict dict conflict cid=%s off=%d: foreign fragment (fp=%08x want=%08x have=%d) — ship rejected", cid, offset, fp, rc.dictTargetFP, rc.dictHave)
		return []string{"ERR dict"}
	}
	if rc.dictBuf == nil {
		rc.dictBuf = make([]byte, total)
		rc.dictCover = make([]byte, total)
	}
	if len(rc.dictBuf) != int(total) {
		return []string{"ERR bad total"}
	}
	newly, conflict := gproxy.DictReassembleInsert(rc.dictBuf, rc.dictCover, int(offset), fragBytes)
	if conflict {
		// Two different dictionaries landed in one reassembly buffer —
		// the agent is shipping content this buffer must not absorb. Abort
		// loudly ("ERR dict" is a policy answer: the agent drops the whole
		// ship and keeps the shared codec) instead of trusting a hybrid
		// dictionary that decodes into silently wrong bytes upstream.
		s.logger.Printf("adict dict conflict cid=%s total=%d off=%d have=%d len=%d", cid, total, offset, rc.dictHave, len(fragBytes))
		return []string{"ERR dict"}
	}
	rc.dictHave += newly
	if rc.dictHave == len(rc.dictBuf) {
		built := gproxy.StreamDictFingerprint(rc.dictBuf)
		builtFP := uint32(built)
		if rc.dictTargetFP != 0 && builtFP != rc.dictTargetFP {
			// The assembled bytes fingerprint differently than every
			// fragment announced: a mix slipped through the per-fragment
			// key (or corrupted fragments). Refuse to install: never hand
			// a hybrid dictionary to the codec.
			s.logger.Printf("adict dict conflict cid=%s: assembled fp=%08x != announced fp=%08x — install refused", cid, builtFP, rc.dictTargetFP)
			return []string{"ERR dict"}
		}
		codec, cerr := gproxy.NewCompressorWithDict(append([]byte(nil), rc.dictBuf...))
		if cerr != nil {
			return []string{"ERR dict"}
		}
		s.logger.Printf("adict dict installed cid=%s len=%d fp=%016x", cid, len(rc.dictBuf), built)
		// The agent built this dictionary itself, so it can decode 0x03 the
		// moment we can emit it: open stream-frame emission immediately
		// (subject to the process-wide dictMode gate) and swap the codec.
		codec.SetStreamEmission(true)
		rc.codec.Store(codec)
		rc.dictDone = true
		rc.dictFP = builtFP
		rc.dictBuf = nil
		rc.dictCover = nil
		rc.expires = now.Add(reverseTTL)
		// The install ACK is fingerprinted ("DONE") and comes strictly
		// after the codec swap — the agent arms 0x03 on this and nothing
		// else, so a frame can never outrun the decoder that must read it.
		return []string{fmt.Sprintf("DONE %08x", builtFP)}
	}
	rc.expires = now.Add(reverseTTL)
	return []string{"OK"}
}

// awrite: agent posts target-to-operator bytes. Server decrypts and writes
// to operator's TCP socket.
//
// Wire (post-session-MAC cutover):
//
//	cid . seq . chunk1 . chunk2 ... . smac . awrite . domain
//
// The seq is both the per-cid awrite ordering key (replay-protected via
// rc.seqAgentIn) and the input to the session MAC, so no extra nonce is
// needed.
func (s *Server) proxyAgentWrite(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) < 4 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	seq, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad seq"}
	}
	smac := args[len(args)-1]
	dataLabels := args[2 : len(args)-1]
	if len(dataLabels) == 0 {
		return []string{"ERR malformed"}
	}

	s.reverse.mu.Lock()
	rc, ok := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if !ok {
		return []string{"ERR unknown cid"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "awrite", seq, smac) {
		return []string{proxyAuthFailResponse}
	}

	rc.mu.Lock()
	if rc.agentClosed {
		rc.mu.Unlock()
		return []string{"ERR closed"}
	}
	if seq <= rc.seqAgentIn {
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		return []string{"OK"}
	}
	if rc.agentEOF {
		rc.mu.Unlock()
		return []string{"ERR closed"}
	}
	if seq > rc.seqAgentIn+awriteWindow {
		rc.mu.Unlock()
		return []string{"ERR seq"}
	}
	rc.mu.Unlock()

	// Agents send lowercase base32; some resolvers upper-case DNS labels
	// in transit. B32DecodeAny picks the right decoder without an extra
	// strings.ToUpper allocation on the hot chunk-write path.
	encoded := strings.Join(dataLabels, "")
	ciphertext, err := dnshelpers.B32DecodeAny(encoded)
	if err != nil {
		return []string{"ERR " + err.Error()}
	}
	// Open into a pooled dst; compressor.Decode below returns a fresh
	// slice so we can release the plaintext scratch after Decode reads it.
	ptBufPtr := gproxy.GetBuf(len(ciphertext))
	plaintext, err := gproxy.OpenChunkTo((*ptBufPtr)[:0], rc.aead, gproxy.DirClientToServer, seq, ciphertext)
	defer gproxy.PutBuf(ptBufPtr)
	if err != nil {
		s.logger.Printf("awrite open failed seq=%d ct-len=%d: %v", seq, len(ciphertext), err)
		return []string{"ERR open"}
	}
	decompressed, err := rc.codec.Load().Decode(plaintext)
	if err != nil {
		flag := byte(0)
		if len(plaintext) > 0 {
			flag = plaintext[0]
		}
		s.logger.Printf("awrite decompress failed seq=%d flag=%#x pt-len=%d: %v", seq, flag, len(plaintext), err)
		return []string{"ERR decompress"}
	}

	rc.mu.Lock()
	if seq <= rc.seqAgentIn {
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		return []string{"OK"}
	}
	if rc.agentEOF {
		rc.mu.Unlock()
		return []string{"ERR closed"}
	}
	if rc.oooWrite == nil {
		rc.oooWrite = make(map[uint64][]byte)
	}
	rc.oooWrite[seq] = decompressed
	for {
		batch := rc.drainContiguousWritesLocked(drainBatchSize)
		if len(batch) == 0 {
			break
		}
		// Acquire writeMu before releasing rc.mu so the writev order
		// matches the drain order (rc.mu → writeMu hierarchy).
		s.tracef("drain commit len=%d applied=%d", len(batch), rc.seqAgentIn)
		rc.writeMu.Lock()
		rc.mu.Unlock()
		err := rc.commitOperatorWrite(batch)
		rc.writeMu.Unlock()
		if err != nil {
			s.metrics.OperatorWriteFails.Add(1)
			s.reverseCloseConn(cid, rc, "operator write: "+err.Error())
			return []string{"ERR write"}
		}
		rc.mu.Lock()
	}
	rc.expires = now.Add(reverseTTL)
	rc.mu.Unlock()
	return []string{"OK"}
}

// aclose: agent signals tunnel closure (target EOF or agent-side error).
//
// Wire (post-session-MAC cutover):
//
//	cid . nonce . smac . aclose . domain
//
// Idempotent — repeated aclose on the same nonce is silently absorbed (the
// agent might retry on a DNS timeout). Unknown-cid still answers OK so the
// agent's defer doesn't have to distinguish "raced GC" from a real failure.
func (s *Server) proxyAgentClose(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) != 3 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	nonce, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad nonce"}
	}
	smac := args[2]

	s.reverse.mu.Lock()
	rc, ok := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if !ok {
		return []string{"OK"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "aclose", nonce, smac) {
		return []string{proxyAuthFailResponse}
	}
	// We deliberately don't reject duplicate nonces here — aclose is
	// already idempotent. The MAC binds the nonce, so replay can't free
	// new state.
	_ = now
	s.reverseCloseConn(cid, rc, "agent close")
	return []string{"OK"}
}

// axchg: full-duplex hot path. One DNS query carries an awrite chunk *and*
// pulls an aread chunk in the same round-trip. For SSH/REPL-style traffic
// this halves the perceived latency vs sequential awrite+aread.
//
// Wire (request):
//
//	cid . write_seq . chunk1 . chunk2 ... . ["x-tcp"] . read_nonce . smac . axchg . domain
//
// write_seq == 0 means "no payload, this is a pure read". When write_seq > 0
// the labels between it and read_nonce are the base32 ciphertext chunks (same
// encoding as awrite).
//
// Wire (TXT response, two-line minimum):
//
//	"ACK <write_seq>"          (or "ACK 0" for pure read)
//	"DATA <read_seq>" + b64    or "EMPTY" or "CLOSED" or "WAIT"
//	... b64 chunks ...
//
// MAC is computed over (axchg, read_nonce) — write_seq is implicitly bound
// via the awrite-seq replay tracking (rc.seqAgentIn), so a single nonce
// guards just the aread component.
func (s *Server) proxyAgentExchangeFull(args []string, now time.Time, maxRead int, extra [][]byte) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) < 4 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	writeSeq, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad seq"}
	}
	smac := args[len(args)-1]
	readNonce, err := strconv.ParseUint(args[len(args)-2], 16, 64)
	if err != nil {
		return []string{"ERR bad nonce"}
	}
	// Optional read ACK and TCP hint live immediately before the nonce/smac
	// trailer.  They contain '-' and therefore cannot collide with base32
	// ciphertext labels.
	chunksEnd := len(args) - 2
	var readAck uint64
	if chunksEnd > 0 && strings.HasPrefix(toLowerFast(args[chunksEnd-1]), "a-") {
		readAck, err = strconv.ParseUint(args[chunksEnd-1][2:], 16, 64)
		if err != nil {
			return []string{"ERR bad ack"}
		}
		chunksEnd--
	}
	if chunksEnd > 0 && strings.EqualFold(args[chunksEnd-1], gproxy.AxchgTCPMarker) {
		maxRead = gproxy.MaxReadBytesTCP
		chunksEnd--
	}
	dataLabels := args[2:chunksEnd]

	s.reverse.mu.Lock()
	rc, ok := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if !ok {
		return []string{"CLOSED"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "axchg", readNonce, smac) {
		return []string{proxyAuthFailResponse}
	}

	rc.mu.Lock()
	cached, wait, owner := rc.beginResponse(readNonce, now)
	if writeSeq > 0 {
		s.tracef("axchg write req nonce=%d wseq=%d labels=%d extra=%d cached=%v wait=%v owner=%v", readNonce, writeSeq, len(dataLabels), len(extra), cached != nil, wait != nil, owner)
	}
	if cached != nil {
		rc.mu.Unlock()
		return cached
	}
	if wait != nil {
		rc.mu.Unlock()
		timer := time.NewTimer(longPollWindow + time.Second)
		select {
		case <-wait:
			timer.Stop()
			rc.mu.Lock()
			entry := rc.responseCache[readNonce]
			if out := rc.materializeCachedResponseLocked(entry); out != nil {
				rc.mu.Unlock()
				return out
			}
			rc.mu.Unlock()
			return []string{"ERR retry"}
		case <-timer.C:
			return []string{"ERR retry"}
		}
	}
	if !owner {
		rc.mu.Unlock()
		return []string{proxyAuthFailResponse}
	}
	duplicateNonce := !rc.acceptNonce(readNonce)
	if writeSeq > 0 {
		s.tracef("axchg write apply nonce=%d wseq=%d dup=%v", readNonce, writeSeq, duplicateNonce)
	}
	rc.applyReadAck(readAck, now)
	rc.mu.Unlock()
	if duplicateNonce {
		s.metrics.NonceReplays.Add(1)
	}

	// --- Write phase (if any) ------------------------------------------------
	// A write speaks ONE presentation (C1): base32 ciphertext labels in the
	// QNAME (classic), or no labels at all with the framed chunk bundle in
	// the query's ADDITIONAL TXT record covering sequence numbers
	// (writeSeq-len+1)..writeSeq. Neither means an unanswerable write —
	// "ERR malformed", which is also what an older peer answers a bundled
	// query with; the agent reads it as the silent-fallback signal and
	// re-sends the SAME sealed chunks in classic presentation.
	writeStatus, writeFail := s.applyAxchgWritePhase(rc, writeSeq, dataLabels, extra, now)
	if writeFail != nil {
		rc.finishResponse(readNonce, writeFail, now)
		return writeFail
	}

	// A compact response-cache entry may have been evicted before a delayed
	// TCP retry arrived. The nonce proves this request was handled already.
	// Re-apply the write idempotently, but never drain a new read chunk: return
	// the oldest retained outbound sequence (or EMPTY/CLOSED) instead.
	if duplicateNonce {
		readSegs := s.collectRetainedAxchgRead(rc, now)
		out := make([]string, 0, 1+len(readSegs))
		out = append(out, writeStatus)
		out = append(out, readSegs...)
		rc.finishResponse(readNonce, out, now)
		return out
	}

	// --- Read phase ----------------------------------------------------------
	// Long-poll only makes sense on pure-read axchgs. When the request
	// already delivered a write chunk, the server has done useful work and
	// should answer immediately so the agent's pipeline doesn't stall on
	// 16 workers all parked for longPollWindow at once.
	readSegs := s.collectAxchgRead(rc, maxRead, now, writeSeq == 0)

	out := make([]string, 0, 1+len(readSegs))
	out = append(out, writeStatus)
	out = append(out, readSegs...)
	rc.finishResponse(readNonce, out, now)
	return out
}

// applyAxchgWrite folds the awrite seq/data path into a single call so axchg
// doesn't duplicate proxyAgentWrite. Returns the per-protocol status string
// ("ACK <seq>", "ERR ...") to put on the first response line.
// applyAxchgWritePhase runs the awrite half of an axchg round. A write speaks
// ONE presentation (C1): base32 ciphertext labels in the QNAME (classic), or
// no labels at all with the framed chunk bundle in the query's ADDITIONAL TXT
// record covering sequence numbers (writeSeq-len+1)..writeSeq. Neither means
// an unanswerable write — "ERR malformed", which is also what an older peer
// answers a bundled query with; the agent reads it as the silent-fallback
// signal and re-sends the SAME sealed chunks in classic presentation.
//
// Returns the write status line ("ACK <writeSeq>") on success, or a non-nil
// answer to send instead on refusal ("ERR <x>", with the "SYNC <applied>"
// resync hint appended where relevant). Callers that ACK a write MUST run
// this phase first: echoing the agent's declared sequence without applying
// the chunks strands the byte stream (the "r-" fragment-retry bug).
func (s *Server) applyAxchgWritePhase(rc *reverseConn, writeSeq uint64, dataLabels []string, extra [][]byte, now time.Time) (string, []string) {
	writeStatus := "ACK " + strconv.FormatUint(writeSeq, 16)
	if writeSeq == 0 {
		return writeStatus, nil
	}
	switch {
	case len(dataLabels) > 0 && len(extra) > 0:
		return "", []string{"ERR malformed"}
	case len(dataLabels) > 0:
		writeStatus = s.applyAxchgWrite(rc, writeSeq, dataLabels, now)
	case len(extra) > 0:
		ctChunks, ferr := gproxy.DecodeExtraUplinkFrames(extra)
		if ferr != nil || uint64(len(ctChunks)) > writeSeq {
			return "", []string{"ERR malformed"}
		}
		base := writeSeq - uint64(len(ctChunks)) + 1
		s.tracef("bundle writeSeq=%d frames=%d base=%d", writeSeq, len(ctChunks), base)
		for i, ct := range ctChunks {
			if st := s.applyAxchgWriteCT(rc, base+uint64(i), ct, now); strings.HasPrefix(st, "ERR") {
				s.tracef("bundle chunk ERR seq=%d st=%s", base+uint64(i), st)
				return "", attachSeqResync(rc, []string{st}, st)
			}
		}
	default:
		return "", []string{"ERR malformed"}
	}
	if strings.HasPrefix(writeStatus, "ERR") {
		return "", attachSeqResync(rc, []string{writeStatus}, writeStatus)
	}
	return writeStatus, nil
}

func (s *Server) applyAxchgWrite(rc *reverseConn, seq uint64, dataLabels []string, now time.Time) string {
	// Agents send lowercase base32; some resolvers upper-case DNS labels
	// in transit. B32DecodeAny picks the right decoder without an extra
	// strings.ToUpper allocation on the hot chunk-write path.
	encoded := strings.Join(dataLabels, "")
	ciphertext, err := dnshelpers.B32DecodeAny(encoded)
	if err != nil {
		return "ERR " + err.Error()
	}
	return s.applyAxchgWriteCT(rc, seq, ciphertext, now)
}

// applyAxchgWriteCT is the write path for ONE already-decoded chunk: the
// classic label presentation and the C1 ADDITIONAL bundle both land here.
// The sequence number is the idempotence key — one seq carries exactly one
// ciphertext forever (the agent seals each chunk once), so retransmitted and
// replayed runs fast-path below without re-applying, and the anti-replay
// bookkeeping (rc.seqAgentIn) stays a simple monotone counter.
// tracef emits heavy per-chunk write-path tracing only when the test harness
// asks for it (GDNS2TCP_TEST_SRVLOG). Per-chunk lines at bulk rates flood the
// journal — the operational lesson behind the "36k log lines" incident — so
// production runs stay quiet by default.
func (s *Server) tracef(format string, args ...any) {
	if os.Getenv("GDNS2TCP_TEST_SRVLOG") != "" {
		s.logger.Printf(format, args...)
	}
}

// refusedSeqLog bounds the "axchgWrite refused ... drill-down" line: a stuck
// applied sequence can refuse thousands of chunks per minute and an
// unconditional log per refused chunk feeds the system journal faster than it
// drains. The first refusals and then every 256th keep the event visible
// without the flood.
var refusedSeqLogged atomic.Int64

func (s *Server) logRefusedWrite(seq, applied, ooo uint64, ctLen int) {
	n := refusedSeqLogged.Add(1)
	if n <= 16 || n%256 == 0 {
		s.logger.Printf("axchgWrite refused seq=%d applied=%d ooo=%d window=%d ct-len=%d (refusal #%d)", seq, applied, ooo, awriteWindow, ctLen, n)
	}
}

// appliedAxchgSeq reads the write path's confirmed contiguous sequence — the
// "how far the stream really is" answer the "ERR seq" refusal carries back to
// the agent (segment 2 of the answer as "SYNC <hex>") so the agent can resync
// its job cursors to acknowledged state instead of blindly retrying into the
// same wall.
func (rc *reverseConn) appliedAxchgSeq() uint64 {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.seqAgentIn
}

// attachSeqResync adds the resync hint segment to an "ERR seq" write answer.
// Old agents only read the first line ("ERR seq") and ignore the trailing
// segments, so the hint is invisible to them; new agents use it to move their
// job cursors to the server's confirmed state.
func attachSeqResync(rc *reverseConn, out []string, st string) []string {
	if st == "ERR seq" {
		return append(out, "SYNC "+strconv.FormatUint(rc.appliedAxchgSeq(), 16))
	}
	return out
}

func (s *Server) applyAxchgWriteCT(rc *reverseConn, seq uint64, ciphertext []byte, now time.Time) string {
	rc.mu.Lock()
	if rc.agentClosed {
		rc.mu.Unlock()
		return "ERR closed"
	}
	if seq <= rc.seqAgentIn {
		s.tracef("chunk %d -> FAST1 applied=%d ooo=%d", seq, rc.seqAgentIn, len(rc.oooWrite))
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		return "ACK " + strconv.FormatUint(seq, 16)
	}
	if rc.agentEOF {
		rc.mu.Unlock()
		return "ERR closed"
	}
	if seq > rc.seqAgentIn+awriteWindow {
		// A refused write is a stream-integrity event worth drilling into
		// when a transfer wedges; rate-limited because a stuck applied
		// sequence refuses in storms (see logRefusedWrite). A modern agent
		// re-sends this sequence after the resync hint, so the refusal is
		// recovery traffic, not a strand.
		s.logRefusedWrite(seq, rc.seqAgentIn, uint64(len(rc.oooWrite)), len(ciphertext))
		rc.mu.Unlock()
		return "ERR seq"
	}
	rc.mu.Unlock()

	// Open into a pooled dst; compressor.Decode below returns a fresh
	// slice so we can release the plaintext scratch after Decode reads it.
	ptBufPtr := gproxy.GetBuf(len(ciphertext))
	plaintext, err := gproxy.OpenChunkTo((*ptBufPtr)[:0], rc.aead, gproxy.DirClientToServer, seq, ciphertext)
	defer gproxy.PutBuf(ptBufPtr)
	if err != nil {
		s.logger.Printf("axchgWrite open failed seq=%d ct-len=%d: %v", seq, len(ciphertext), err)
		return "ERR open"
	}
	decompressed, err := rc.codec.Load().Decode(plaintext)
	if err != nil {
		flag := byte(0)
		if len(plaintext) > 0 {
			flag = plaintext[0]
		}
		s.logger.Printf("axchgWrite decompress failed seq=%d flag=%#x pt-len=%d: %v", seq, flag, len(plaintext), err)
		return "ERR decompress"
	}

	rc.mu.Lock()
	if seq <= rc.seqAgentIn {
		s.tracef("chunk %d -> FAST2 applied=%d ooo=%d", seq, rc.seqAgentIn, len(rc.oooWrite))
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		return "ACK " + strconv.FormatUint(seq, 16)
	}
	if rc.agentEOF {
		rc.mu.Unlock()
		return "ERR closed"
	}
	if rc.oooWrite == nil {
		rc.oooWrite = make(map[uint64][]byte)
	}
	if _, dup := rc.oooWrite[seq]; dup {
		s.tracef("chunk %d -> OVERWRITE in ooo (applied=%d)", seq, rc.seqAgentIn)
	}
	rc.oooWrite[seq] = decompressed
	s.tracef("chunk %d -> STORED applied=%d ooo=%d", seq, rc.seqAgentIn, len(rc.oooWrite))
	for {
		batch := rc.drainContiguousWritesLocked(drainBatchSize)
		if len(batch) == 0 {
			break
		}
		// Acquire writeMu before releasing rc.mu so the writev order
		// matches the drain order (rc.mu → writeMu hierarchy).
		s.tracef("drain commit len=%d applied=%d", len(batch), rc.seqAgentIn)
		rc.writeMu.Lock()
		rc.mu.Unlock()
		err := rc.commitOperatorWrite(batch)
		rc.writeMu.Unlock()
		if err != nil {
			s.metrics.OperatorWriteFails.Add(1)
			cidLookup := s.cidForReverseConn(rc)
			s.reverseCloseConn(cidLookup, rc, "operator write: "+err.Error())
			return "ERR write"
		}
		rc.mu.Lock()
	}
	rc.expires = now.Add(reverseTTL)
	rc.mu.Unlock()
	return "ACK " + strconv.FormatUint(seq, 16)
}

// collectAxchgRead drains up to maxRead bytes of op→agent data into a TXT
// segment list ("DATA <seq>" + b64 chunks), or returns ["EMPTY"]/["CLOSED"]
// when there's nothing pending / the tunnel is dead.
//
// Шаг C: when allowLongPoll is true and the buffer is empty on entry, the
// call parks for up to longPollWindow waiting for new operator bytes. A
// signal from reversePumpOperator wakes us inside ~one operator-side TCP
// segment. Callers pass allowLongPoll=false on the write-bearing axchg
// path so a 16-worker pipeline doesn't stall behind 16 simultaneous parks.
func (s *Server) collectAxchgRead(rc *reverseConn, maxRead int, now time.Time, allowLongPoll bool) []string {
	if allowLongPoll {
		rc.mu.Lock()
		bufEmpty := rc.opToAgent.Len() == 0
		window := rc.adaptivePollWind
		if window < 50*time.Millisecond || window > 500*time.Millisecond {
			window = longPollWindow
		}
		if rc.axchgHadData && !rc.lastAxchgTime.IsZero() {
			delta := now.Sub(rc.lastAxchgTime)
			if delta > 0 && delta < 5*time.Second {
				if rc.adaptivePollWind == 0 {
					rc.adaptivePollWind = delta
				} else {
					rc.adaptivePollWind = (rc.adaptivePollWind*3 + delta) / 4
				}
				if rc.adaptivePollWind < 50*time.Millisecond {
					rc.adaptivePollWind = 50 * time.Millisecond
				}
				if rc.adaptivePollWind > 500*time.Millisecond {
					rc.adaptivePollWind = 500 * time.Millisecond
				}
			}
		}
		rc.lastAxchgTime = now
		rc.mu.Unlock()
		if bufEmpty {
			rc.awaitReadData(window)
		}
	}

	rc.mu.Lock()
	if len(rc.outbound)+rc.outboundInFlight >= maxOutboundUnacked {
		// Window exhausted: hold new data back (EMPTY) instead of draining
		// more the conn cannot retain. The previous behaviour re-sent the
		// oldest retained chunk here on every poll — a duplicate pull of
		// data the agent already had whenever its ACK was merely in flight
		// (O3). A retained chunk is only re-sent once its retransmit timer
		// marks it as plausibly lost.
		if data := rc.retransmitReadyOldestLocked(now); data != nil {
			rc.axchgHadData = true
			rc.expires = now.Add(reverseTTL)
			rc.mu.Unlock()
			return data
		}
		rc.axchgHadData = false
		rc.mu.Unlock()
		return []string{"EMPTY"}
	}
	if rc.opToAgent.Len() == 0 {
		// An unacked outbound chunk may have been lost in transit (UDP
		// response dropped by an overloaded kernel buffer, resolver
		// hiccup). Re-deliver the oldest one instead of CLOSED/EMPTY so
		// the agent's reorder buffer never strands a gap — applyReadAck
		// releases a chunk only after the agent confirmed writing it to
		// its target. Without this re-delivery a lost chunk stayed
		// stranded until the 128-chunk unacked cap fired, and the CLOSED
		// below truncated the agent's stream at that gap ("stream
		// truncated at seq N, K chunks lost" → silent target data loss).
		// The tunnel-end CLOSED is emitted only once every retained chunk
		// has been re-delivered and acknowledged.
		//
		// O3: the re-send is gated by the retransmit timer. While the ACK
		// is merely in flight (the normal state on a healthy channel —
		// every poll would otherwise pull a copy) the poll answers EMPTY;
		// the chunk is only re-sent once it looks genuinely lost, so
		// duplicate pulls fall to ~0 while the no-gap guarantee stands.
		if data := rc.retransmitReadyOldestLocked(now); data != nil {
			rc.axchgHadData = true
			rc.expires = now.Add(reverseTTL)
			rc.mu.Unlock()
			return data
		}
		isClosed := rc.readEOFReadyLocked()
		rc.axchgHadData = isClosed
		rc.expires = now.Add(reverseTTL)
		rc.mu.Unlock()
		if isClosed {
			return []string{"CLOSED"}
		}
		return []string{"EMPTY"}
	}
	// A4c: identical downlink packing as collectAgentRead — see
	// pickReadPackLocked.
	take := rc.pickReadPackLocked(maxRead)
	rawBuf := gproxy.GetBuf(take)
	// See collectAgentRead for the panic-safe defer pattern rationale.
	defer gproxy.PutBuf(rawBuf)
	_, _ = rc.opToAgent.Read(*rawBuf)
	rc.seqOpToA++
	seq := rc.seqOpToA
	rc.outboundInFlight++
	rc.outboundReservedBytes += take
	rc.expires = now.Add(reverseTTL)
	rc.mu.Unlock()

	committed := false
	defer func() {
		if !committed {
			rc.mu.Lock()
			rc.outboundInFlight--
			rc.outboundReservedBytes -= take
			rc.opCond.Broadcast()
			rc.mu.Unlock()
		}
	}()

	plaintext := rc.codec.Load().Encode(*rawBuf)
	// Same pool-friendly seal pattern as collectAgentRead.
	ctBufPtr2 := gproxy.GetBuf(len(plaintext) + 16)
	defer gproxy.PutBuf(ctBufPtr2)
	ct := gproxy.SealChunkTo((*ctBufPtr2)[:0], rc.aead, gproxy.DirServerToClient, seq, plaintext)
	b64 := base64.StdEncoding.EncodeToString(ct)
	out := []string{"DATA " + strconv.FormatUint(seq, 16)}
	out = append(out, codec.ChunkString(b64, codec.TXTChunkSize)...)
	rc.mu.Lock()
	committed = true
	if rc.outbound == nil {
		rc.outbound = make(map[uint64]outboundProxyResponse)
	}
	rc.outboundInFlight--
	rc.outboundReservedBytes -= take
	rc.outbound[seq] = outboundProxyResponse{
		segments:   cloneSegments(out),
		plainBytes: take,
		lastSent:   now,
		sends:      1,
	}
	rc.outboundPlainBytes += take
	rc.axchgHadData = true
	rc.mu.Unlock()
	return out
}

// readEOFReadyLocked requires every reserved DATA chunk to be published
// and acknowledged before propagating the operator's write-side EOF.
func (rc *reverseConn) readEOFReadyLocked() bool {
	return (rc.opClosed || rc.agentClosed) && rc.opToAgent.Len() == 0 && rc.outboundInFlight == 0 && len(rc.outbound) == 0
}

func (rc *reverseConn) oldestOutboundLocked() []string {
	var (
		seq  uint64
		data []string
	)
	for candidate, retained := range rc.outbound {
		if candidate <= rc.readAck {
			continue
		}
		if data == nil || candidate < seq {
			seq, data = candidate, retained.segments
		}
	}
	return data
}

func (s *Server) collectRetainedAxchgRead(rc *reverseConn, now time.Time) []string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if data := rc.oldestOutboundLocked(); data != nil {
		rc.expires = now.Add(reverseTTL)
		return data
	}
	rc.expires = now.Add(reverseTTL)
	if rc.readEOFReadyLocked() {
		return []string{"CLOSED"}
	}
	return []string{"EMPTY"}
}

// cidForReverseConn does a reverse lookup; used only on the rare error path
// where we already have rc but need to print the cid for logging.
func (s *Server) cidForReverseConn(rc *reverseConn) string {
	s.reverse.mu.Lock()
	defer s.reverse.mu.Unlock()
	for cid, c := range s.reverse.conns {
		if c == rc {
			return cid
		}
	}
	return "?"
}

// --- Cleanup & shutdown ----------------------------------------------------

func (s *Server) proxyCleanupExpired(now time.Time) {
	if s.reverse == nil {
		return
	}
	s.reverse.mu.Lock()
	snapshot := make([]struct {
		cid string
		rc  *reverseConn
	}, 0, len(s.reverse.conns))
	for cid, rc := range s.reverse.conns {
		snapshot = append(snapshot, struct {
			cid string
			rc  *reverseConn
		}{cid: cid, rc: rc})
	}
	s.reverse.mu.Unlock()

	var expiredConns []struct {
		cid string
		rc  *reverseConn
	}
	for _, item := range snapshot {
		item.rc.mu.Lock()
		if item.rc.leaseModern && !now.Before(item.rc.leaseExpires) {
			// Keep the CID in pending: the next agent poll will acquire a
			// new lease.  Only the abandoned lease itself expires.
			item.rc.leaseID = ""
			item.rc.leaseExpires = time.Time{}
			item.rc.leaseModern = false
		}
		for nonce, entry := range item.rc.responseCache {
			if entry.ready && !now.Before(entry.expires) {
				delete(item.rc.responseCache, nonce)
				continue
			}
			// A !ready entry past its owner deadline means the goroutine
			// that reserved the nonce never called finishResponse — panic
			// mid-work, forgotten error path, whatever the cause.  Close
			// entry.done so any parked axchg waiter unblocks with ERR
			// retry, then drop the slot.  Without this pass those entries
			// would live until the whole cid was closed, and if enough of
			// them accumulated the map would hit maxProxyResponseCache
			// with only unready entries, jamming further axchg on the cid.
			if !entry.ready && !now.Before(entry.expires) {
				if entry.done != nil {
					close(entry.done)
					entry.done = nil
				}
				delete(item.rc.responseCache, nonce)
			}
		}
		item.rc.compactResponseOrderLocked()
		expired := now.After(item.rc.expires)
		both := item.rc.opClosed && item.rc.agentClosed
		item.rc.mu.Unlock()
		if !expired && !both {
			continue
		}
		expiredConns = append(expiredConns, struct {
			cid string
			rc  *reverseConn
		}{cid: item.cid, rc: item.rc})
	}
	// These maps are diagnostic-only.  Without cleanup a long-running
	// server that sees many transient DNS source addresses grows forever.
	s.reverse.agentReadyMu.Lock()
	for addr, seen := range s.reverse.knownAgents {
		if now.Sub(seen) > reverseTTL {
			delete(s.reverse.knownAgents, addr)
		}
	}
	s.reverse.agentReadyMu.Unlock()
	s.reverse.authFailLogMu.Lock()
	for addr, seen := range s.reverse.lastAuthFailLog {
		if now.Sub(seen) > reverseTTL {
			delete(s.reverse.lastAuthFailLog, addr)
		}
	}
	s.reverse.authFailLogMu.Unlock()
	// The agent-initiated-open replay guard only needs to outlive the HMAC
	// replay window (VerifyAuthWindowMinutes); reverseTTL covers it with room
	// to spare and keeps the map bounded alongside the other diagnostics.
	s.reverse.mu.Lock()
	for cid, seen := range s.reverse.closedCids {
		if now.Sub(seen) > reverseTTL {
			delete(s.reverse.closedCids, cid)
		}
	}
	s.reverse.mu.Unlock()
	for _, item := range expiredConns {
		s.reverseCloseConn(item.cid, item.rc, "idle past "+reverseTTL.String())
	}
}

// proxyShutdown closes the SOCKS5 listener and every live tunnel.
func (s *Server) proxyShutdown() {
	if s.reverse == nil {
		return
	}
	s.reverse.shutdownOnce.Do(func() {
		close(s.reverse.shutdownCh)
	})
	s.reverse.mu.Lock()
	if s.reverse.socksLn != nil {
		_ = s.reverse.socksLn.Close()
	}
	conns := make(map[string]*reverseConn, len(s.reverse.conns))
	for k, v := range s.reverse.conns {
		conns[k] = v
	}
	s.reverse.conns = make(map[string]*reverseConn)
	s.reverse.pending = nil
	s.reverse.mu.Unlock()
	for cid, rc := range conns {
		s.reverseCloseConn(cid, rc, "server shutdown")
	}
}

// --- SOCKS5 wire helpers (RFC 1928 + RFC 1929 auth) ------------------------

const (
	socks5UserPassMethod = 0x02
)

// socks5NoAuthSelect handles the method-selection step when -socks-no-auth is
// set: the server advertises NO AUTHENTICATION REQUIRED (0x00). The client's
// proposed method list is read but only honored insofar as method 0x00 is
// present — any well-formed client offers it.
func socks5NoAuthSelect(conn net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fmt.Errorf("read methods header: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return errors.New("client did not offer no-auth method")
	}
	_, err := conn.Write([]byte{0x05, 0x00})
	return err
}

// socks5Authenticate negotiates method 0x02 (username/password) per RFC 1929.
// Username is fixed to "gdns2tcp"; password must equal the server's -secret.
func socks5Authenticate(conn net.Conn, secret string) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fmt.Errorf("read methods header: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	hasUserPass := false
	for _, m := range methods {
		if m == socks5UserPassMethod {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return errors.New("client did not offer username/password method")
	}
	if _, err := conn.Write([]byte{0x05, socks5UserPassMethod}); err != nil {
		return err
	}
	// Subnegotiation: VER(1)=01, ULEN(1), UNAME, PLEN(1), PASSWD.
	vlen := make([]byte, 2)
	if _, err := io.ReadFull(conn, vlen); err != nil {
		return err
	}
	if vlen[0] != 0x01 {
		return fmt.Errorf("unsupported subneg version %d", vlen[0])
	}
	uname := make([]byte, int(vlen[1]))
	if _, err := io.ReadFull(conn, uname); err != nil {
		return err
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(conn, plen); err != nil {
		return err
	}
	passwd := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(uname, []byte("gdns2tcp")) != 1 || subtle.ConstantTimeCompare(passwd, []byte(secret)) != 1 {
		_, _ = conn.Write([]byte{0x01, 0x01}) // status≠0 = failure
		return errors.New("invalid credentials")
	}
	_, _ = conn.Write([]byte{0x01, 0x00}) // success
	return nil
}

// socks5ReadConnect parses the CONNECT request and returns "host:port".
func socks5ReadConnect(conn net.Conn) (string, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 0x05 || head[1] != 0x01 {
		return "", fmt.Errorf("unsupported VER/CMD %d/%d", head[0], head[1])
	}
	var host string
	switch head[3] {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", errors.New("empty SOCKS5 domain name")
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	default:
		return "", fmt.Errorf("unsupported ATYP %d", head[3])
	}
	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, pbuf); err != nil {
		return "", err
	}
	port := int(binary.BigEndian.Uint16(pbuf))
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func socks5WriteReply(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// tuneTCPConn applies the TCP_NODELAY + SO_KEEPALIVE pair to a connection
// when it's a *net.TCPConn (the common case here — SOCKS5 operators dial
// over TCP). Silently a no-op for non-TCP transports such as net.Pipe used
// in unit tests.
//
// Why both:
//   - NoDelay: a SSH/REPL keystroke flushes ~5 bytes; without NoDelay Nagle
//     batches it with the next ACK, adding up to ~40 ms of perceived RTT.
//   - KeepAlive: long-idle SOCKS5 sessions silently die in NAT after a few
//     minutes. The 30 s probe interval keeps the conntrack entry warm.
func tuneTCPConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
}
