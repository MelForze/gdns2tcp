package main

// A5 per-stream dictionary shipping. The sample picker and stream codec live
// in internal/proxy/streamdict.go; this file moves a trained-on-the-wire
// dictionary from the agent (which sees the stream's first bytes) to the
// server (which must decode them): the agent seals the dictionary into
// adict fragments, the server reassembles and installs the codec
// (internal/dnsserver proxyAgentDict), and only then does the agent's
// encoder switch to 0x03 stream-dictionary frames. Until the last ack the
// stream keeps flowing on shared/plain frames, so the switch can never race
// the reader — old frames stay decodable by both codec generations.
//
// Two of the three A5 follow-up refinements live here (the third, sample
// selection, is inside BuildStreamDict):
//
//   (1) Adaptive dict selection: maybeShipStreamDict probes the stream codec
//       against the fallback codec on a small held-out warmup sample
//       (gproxy.StreamDictWorthShipping) and only pays the ~2 KiB adict
//       transfer when the stream codec wins by a clear margin. Streams the
//       dictionary would not help keep their current codec silently.
//   (2) Adaptive adict parallelism: shipStreamDict measures per-fragment
//       round-trip latency on a first probe wave and widens (or, on loss,
//       narrows) the fragments-in-flight ladder — see adictParallelFor.
//
// Each item is independently toggleable through the gproxy knobs, which the
// init() below wires to env vars so operators can isolate one effect live
// without a rebuild (this file owns that wiring; main.go is untouched):
//
//	GDNS2TCP_A5_DICT_SELECT=off    -> StreamDictAdaptiveSelect = false (item 1)
//	GDNS2TCP_A5_ADICT_PARALLEL=off -> AdictAdaptiveParallel = false (item 2)
//	GDNS2TCP_A5_RICH_SAMPLES=off   -> StreamDictRichSampling = false (item 3)
//
// Accepted boolean spellings: 1/on/true/yes and 0/off/false/no/legacy/old.

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// init wires the three A5 A/B env overrides onto the gproxy knobs. Startup
// only: the knobs are plain bools read by one-shot per-stream decisions, so
// flipping them before any stream is armed is the supported control point.
func init() {
	if v, ok := os.LookupEnv("GDNS2TCP_A5_DICT_SELECT"); ok {
		gproxy.StreamDictAdaptiveSelect = a5EnvBool(v, gproxy.StreamDictAdaptiveSelect)
	}
	if v, ok := os.LookupEnv("GDNS2TCP_A5_ADICT_PARALLEL"); ok {
		gproxy.AdictAdaptiveParallel = a5EnvBool(v, gproxy.AdictAdaptiveParallel)
	}
	if v, ok := os.LookupEnv("GDNS2TCP_A5_RICH_SAMPLES"); ok {
		gproxy.StreamDictRichSampling = a5EnvBool(v, gproxy.StreamDictRichSampling)
	}
}

// a5EnvBool parses an A/B toggle value; anything unrecognized keeps the
// current setting so a typo can never silently invert an experiment.
func a5EnvBool(v string, current bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "on", "true", "yes":
		return true
	case "0", "off", "false", "no", "legacy", "old":
		return false
	}
	return current
}

// adictFragBytes is the maximum plaintext size of one adict fragment. The
// sealed (AEAD tag +16) and base32 (x8/5) fragment shares the QNAME with
// four metadata labels plus smac; on typical zones the 64 B cap fits with
// room to spare, and pickAdictFragBytes shrinks it (down to
// adictFragMinBytes) on zones where the assembled name would breach 253
// chars. A 2 KiB dictionary ships in 32-43 fragments.
const (
	adictFragBytes    = 64
	adictFragMinBytes = 16
)

// Item (2) — adaptive adict parallelism. The transfer costs one round-trip
// per fragment, so on a latency-bound link the fragments-in-flight count is
// the whole story: 32 fragments at 8-wide is 4 network RTTs, at 32-wide a
// single one. The ladder widens only while it actually shortens the
// transfer (see adictParallelFor) and steps back down at the first sign of
// loss (adictParallelBackoff), so a clean low-RTT path keeps the historical
// 8-wide behavior (which also never crowds the axchg workers).
const (
	// adictParallelMin is the floor (and the historical fixed width); a
	// healthy low-RTT transfer stays here — "serial-ish" by design.
	adictParallelMin = 8
	// adictParallelMax caps the ladder. The server side places no
	// concurrency limit on adict reassembly (offset-idempotent coverage
	// map, all-or-nothing at the caller), so 32 in flight is safe; the cap
	// is purely about not starving the data-plane workers.
	adictParallelMax = 32
	// adictLatencyBoundRTT is the measured per-fragment RTT above which the
	// upload is judged latency-bound and the ladder may widen. Below it,
	// more concurrency buys little and just crowds the resolver.
	adictLatencyBoundRTT = 40 * time.Millisecond
	// adictShipBudget is the target wall time for the whole dictionary
	// transfer: the ladder picks the NARROWEST width whose flight count
	// (ceil(fragments/width)) fits in the budget at the measured RTT, so
	// the upload widens only as far as latency actually demands.
	adictShipBudget = 250 * time.Millisecond
	// adictLossBackoff: when at least 1/adictLossBackoff of a wave needed a
	// retry (timeout/loss), step the ladder one rung toward
	// adictParallelMin for the remainder of the transfer. Down-only: after
	// loss is seen the upload never widens again this ship.
	adictLossBackoff = 4
)

// adictParallelLadder is the discrete widths (2) scales through.
var adictParallelLadder = [...]int{8, 16, 24, 32}

// adictFlights is how many sequential round-trips nFrags fragments take at
// the given width.
func adictFlights(nFrags, parallel int) int {
	if parallel < 1 {
		parallel = 1
	}
	return (nFrags + parallel - 1) / parallel
}

// adictParallelFor picks the fragments-in-flight width for a transfer of
// nFrags fragments given the probed per-fragment RTT (item (2)). Off
// (AdictAdaptiveParallel) or below the latency-bound threshold: the fixed
// adictParallelMin. Otherwise the narrowest ladder rung (>= 16, always at
// least the probe wave's own width) whose total flight time lands inside
// adictShipBudget, saturating at adictParallelMax.
func adictParallelFor(nFrags int, rtt time.Duration) int {
	if !gproxy.AdictAdaptiveParallel || rtt < adictLatencyBoundRTT {
		return adictParallelMin
	}
	for _, p := range []int{16, 24, 32} {
		if p >= adictParallelMax || time.Duration(adictFlights(nFrags, p))*rtt <= adictShipBudget {
			return p
		}
	}
	return adictParallelMax
}

// adictParallelBackoff steps the ladder one rung toward adictParallelMin —
// the loss signal's only effect. Rungs above adictParallelMax are treated as
// adictParallelMax so any future caller value degrades gracefully.
func adictParallelBackoff(parallel int) int {
	if parallel > adictParallelMax {
		parallel = adictParallelMax
	}
	for i := len(adictParallelLadder) - 1; i > 0; i-- {
		if parallel >= adictParallelLadder[i] {
			return adictParallelLadder[i-1]
		}
	}
	return adictParallelMin
}

// adictMedianRTT returns the median of the probe wave's per-fragment first
// attempt durations — median (not mean) so one lost fragment (a full timeout
// in the sample) cannot fake a high-RTT link.
func adictMedianRTT(samples []time.Duration) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// pickAdictFragBytes returns the largest fragment size <= adictFragBytes for
// which every adict QNAME of this tunnel/domain fits the 253-char DNS limit
// at worst-case label widths (max uint64 nonce, widest offset). Returns 0
// when even adictFragMinBytes does not fit — the caller then skips the
// dictionary entirely rather than emit names the resolver will reject.
func pickAdictFragBytes(domain string, ts *tunnelSession, cid string, dictLen int) int {
	dict := make([]byte, dictLen)
	for size := adictFragBytes; size >= adictFragMinBytes; size -= adictFragMinBytes {
		// Widest offset label = the last fragment of the dictionary.
		off := dictLen - size
		if off < 0 {
			off = 0
		}
		if len(adictFragName(domain, ts, cid, dict, off, dictLen, ^uint64(0))) <= 253 {
			return size
		}
	}
	return 0
}

// maybeShipStreamDict arms the A5 per-stream dictionary for one tunnel once
// the stream has produced warmup leading bytes. No-op unless -zstd-stream-dict
// is on AND the negotiated protocol is v5+ (older peers have no adict
// transport; the downgrade ladder guarantees we never ask them). The ship
// itself runs in its own goroutine: the reader keeps packing with the shared
// codec meanwhile, and the codec swap at the end is the only cross-thread
// handover (atomic pointer).
func maybeShipStreamDict(cfg config, resolver *txtResolver, ts *tunnelSession, cid string, warmup []byte) {
	if !cfg.zstdStreamDict {
		return
	}
	if cfg.protocolMode == nil || cfg.protocolMode.Load() < agentProtocolV5 {
		return
	}
	dict := gproxy.BuildStreamDict(warmup)
	if dict == nil {
		// Short stream: never worth the ~2 KiB transfer.
		return
	}
	// Item (1) — adaptive selection: before paying the adict transfer,
	// probe the stream codec against the fallback encoding on a small
	// held-out sample of the warmup. Not worth it -> skip shipping SILENTLY
	// and keep whatever codec the stream is on; 0x02/0x01/0x00 frames need
	// no dictionary and nothing else is touched.
	if !gproxy.StreamDictWorthShipping(warmup, dict) {
		return
	}
	codec, err := gproxy.NewCompressorWithDict(dict)
	if err != nil {
		return
	}
	// Install FIRST: decoding with the stream dictionary is safe
	// immediately (incoming 0x02/0x01/0x00 frames still decode), and it
	// closes the race where the server's downlink starts emitting 0x03 the
	// moment IT completes the handshake, before this goroutine runs again.
	// Emission stays off until the server acks every adict fragment —
	// that ack order is what makes 0x03 arrival decodable on BOTH sides.
	ts.codec.Store(codec)
	go func() {
		if shipStreamDict(cfg, resolver, ts, cid, dict) {
			codec.SetStreamEmission(true)
			// Observability hook: an operator watching the agent log can
			// tell exactly when a stream flipped to dictionary frames; the
			// e2e test asserts this line to prove the adict path fired
			// (SHA alone would also pass a silently-unadapted stream).
			// The fingerprint matches the server's "adict dict installed"
			// log — equal on both sides proves the peers held the SAME
			// dictionary when a decode later fails.
			fmt.Fprintf(os.Stderr, "adict cid=%s: per-stream dictionary armed (%dB fp=%016x)\n", cid, len(dict), gproxy.StreamDictFingerprint(dict))
		}
	}()
}

// adictFragName builds one adict QNAME for a fragment, mirroring the
// data-plane command shape (SessionMAC auth, no account token): wireID .
// nonce . total . offset . <sealed frag labels> . smac . adict . <shard>.
// Exposed for the QNAME-budget test.
func adictFragName(domain string, ts *tunnelSession, cid string, dict []byte, off, end int, nonce uint64) string {
	ct := gproxy.SealChunkTo(nil, ts.aead, gproxy.DirClientToServer, nonce, dict[off:end])
	args := []string{
		ts.wireID(cid),
		strconv.FormatUint(nonce, 16),
		strconv.FormatUint(uint64(len(dict)), 16),
		strconv.FormatUint(uint64(off), 16),
		// Fingerprint label (exact position: label #5): the ship's ownership
		// key — the server rejects any fragment whose label disagrees with
		// the first one it accepted, so fragments of two different
		// dictionaries can never mix into one reassembly buffer.
		gproxy.AdictFPLabel(dict),
	}
	args = append(args, codec.ChunkString(b32.EncodeToString(ct), 63)...)
	args = append(args, protocol.SessionMAC(ts.sessionKey, "adict", nonce))
	return protocol.JoinNameFast(domain, "adict", args)
}

// adictFragResult is one fragment's upload outcome plus the latency sample
// item (2) steers the parallelism ladder with. firstRTT is the wall time of
// the fragment's FIRST query attempt (success or not); attempts counts every
// queryNames call it needed. done/doneFP record the server's install
// confirmation ("DONE <fp>") — arming 0x03 emission requires it.
type adictFragResult struct {
	ok       bool
	policy   bool // peer answered with a non-OK policy reply (never retried)
	done     bool // peer confirmed the dictionary is INSTALLED ("DONE <fp>")
	doneFP   string
	firstRTT time.Duration
	attempts int
}

// shipStreamDict ships every dictionary fragment and returns true only when
// the server acked ALL of them AND confirmed the install with a matching
// fingerprint ("DONE <fp>", sent strictly after the server swapped in the
// codec). Per-fragment retries absorb DNS timeouts; an explicit error answer
// ("ERR dict", "GONE", or a peer that half-knows adict) aborts the ship and
// the tunnel quietly keeps the shared dictionary — no stream state is lost
// either way, because 0x02/0x01/0x00 frames remain valid throughout.
//
// Item (2): fragments ship in waves whose width follows the adict parallel
// ladder. The first wave (adictParallelMin fragments) is also the RTT probe;
// its median first-attempt RTT picks the width for the rest of the transfer
// (adictParallelFor), and any wave showing loss steps the width back down
// toward adictParallelMin (adictParallelBackoff). Semantics are unchanged:
// every fragment must be acked, replays stay byte-idempotent server-side,
// and a policy reply keeps the pre-warm "return false but keep draining"
// fail-safe.
func shipStreamDict(cfg config, resolver *txtResolver, ts *tunnelSession, cid string, dict []byte) bool {
	names := cfg.retryShardAuthDomains()
	fragBytes := 0
	for _, domain := range names {
		if size := pickAdictFragBytes(domain, ts, cid, len(dict)); fragBytes == 0 || size < fragBytes {
			fragBytes = size
		}
	}
	if fragBytes == 0 {
		// The configured zones cannot even fit a minimal adict query under
		// 253 chars: skip the dictionary entirely (the stream keeps the
		// shared codec) instead of emitting names resolvers drop.
		return false
	}
	frag := func(off, end int) adictFragResult {
		var res adictFragResult
		for attempt := 0; attempt < 3; attempt++ {
			nonce := ts.nextNonce()
			qnames := make([]string, len(names))
			for i, domain := range names {
				qnames[i] = adictFragName(domain, ts, cid, dict, off, end, nonce)
			}
			start := time.Now()
			resp, err := resolver.queryNames(qnames)
			elapsed := time.Since(start)
			res.attempts++
			if attempt == 0 {
				res.firstRTT = elapsed
			}
			if err != nil {
				continue
			}
			resp = strings.TrimSpace(resp)
			switch {
			case resp == "OK":
				// Accepted/reassembled, install not confirmed yet.
				res.ok = true
				return res
			case strings.HasPrefix(resp, "DONE "):
				// The peer confirms the dictionary is INSTALLED and stamps
				// its fingerprint: this replaces the old ambiguous "OK",
				// which also covered "absorbed but never installed".
				res.ok = true
				res.done = true
				res.doneFP = strings.TrimPrefix(resp, "DONE ")
				return res
			default:
				// "ERR dict" (conflict/foreign fingerprint), "GONE" (the
				// tunnel died before install) or anything else is a policy
				// answer: stop rather than hammer. The stream keeps the
				// shared codec — 0x03 emission never opens.
				res.policy = true
				return res
			}
		}
		return res
	}

	frags := make([][2]int, 0, (len(dict)+fragBytes-1)/fragBytes)
	for off := 0; off < len(dict); off += fragBytes {
		end := off + fragBytes
		if end > len(dict) {
			end = len(dict)
		}
		frags = append(frags, [2]int{off, end})
	}

	ok := true
	sawDone := false
	wantFP := gproxy.AdictFPLabel(dict)
	parallel := adictParallelMin
	for i, wave := 0, 0; i < len(frags); wave++ {
		batch := frags[i:]
		if len(batch) > parallel {
			batch = batch[:parallel]
		}
		i += len(batch)

		results := make([]adictFragResult, len(batch))
		var wg sync.WaitGroup
		sem := make(chan struct{}, parallel)
		for j := range batch {
			wg.Add(1)
			j := j
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				results[j] = frag(batch[j][0], batch[j][1])
			}()
		}
		wg.Wait()

		rtts := make([]time.Duration, 0, len(results))
		lossy := 0
		for _, r := range results {
			if !r.ok {
				ok = false
			}
			if r.done {
				// The completing fragment answers "DONE <fp>" strictly
				// AFTER the server installed the dictionary. A differing
				// fingerprint means the server assembled something else —
				// the deadliest case (it decodes 0x03 into CRC failures or
				// silently wrong bytes), so refuse to arm.
				if r.doneFP != wantFP {
					fmt.Fprintf(os.Stderr, "adict cid=%s: install fingerprint mismatch (peer=%s want=%s) — keeping the shared codec\n", cid, r.doneFP, wantFP)
					ok = false
				} else {
					sawDone = true
				}
			}
			if r.attempts > 1 {
				lossy++ // needed a retry: transient loss/timeout
			}
			rtts = append(rtts, r.firstRTT)
		}

		if wave == 0 {
			// Probe wave done: size the ladder from its median RTT.
			parallel = adictParallelFor(len(frags), adictMedianRTT(rtts))
		} else if lossy*adictLossBackoff >= len(results) && parallel > adictParallelMin {
			// Lossy wave: drop one rung for the remainder (down-only).
			parallel = adictParallelBackoff(parallel)
		}
	}
	if ok && !sawDone {
		// All fragments acked but no "DONE" ever arrived: a peer that only
		// speaks the old "OK" protocol (or an ambiguous teardown). Refusing
		// to arm costs at most compression density; arming blindly costs
		// the stream (0x03 frames a decoder cannot restore). Safety wins.
		fmt.Fprintf(os.Stderr, "adict cid=%s: peer never confirmed install (no DONE) — keeping the shared codec\n", cid)
		return false
	}
	return ok
}
