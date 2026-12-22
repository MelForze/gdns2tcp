package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// TIER F — reverse SOCKS-tunnel (reverse port-forward):
//
// The agent binds -reverse-listen on its own LAN side; every accepted conn
// asks the server to dial -reverse-target in the SERVER's network (the
// rconnect channel verb) and then bridges bytes over the ordinary
// awrite/aread/axchg machinery — the exact inverse of the SOCKS path, where
// the operator's conn is local and the dial is remote. All transfer-layer
// invariants (exactly-once seq delivery, E2 eof-marker half-close, E4
// partial reset) are the untouched runBidirectionalTunnel machinery.
//
// Security default: a bare LPORT binds 127.0.0.1 only. Exposing the listener
// to the LAN requires an explicit host (e.g. 0.0.0.0:9001), and
// -reverse-allow-cidr can then pin the permitted source set.

// reverseForward pairs one LAN-facing listener with the target the SERVER
// dials for conns accepted on it.
type reverseForward struct {
	listenAddr string // canonical "host:port" — loopback host when only a port was given
	target     string // validated "host:port" (gproxy.ParseTarget canonical form)
}

// reverseOpenTimeout bounds one rconnect handshake: the server's own target
// dial gets reverseDialTimeout (10s server-side), so a 15s budget covers one
// slow dial plus a DNS retry round — the same total budget the SOCKS path
// spends on its confirmAgentOpen handshake.
const reverseOpenTimeout = 15 * time.Second

// splitFlagCSV trims entries and drops empties, so "a,, b," behaves like a
// plain two-element list instead of feeding holes into validation.
func splitFlagCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if entry := strings.TrimSpace(part); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// reverseListenAddr canonicalizes one -reverse-listen entry. A bare LPORT
// (all digits) binds 127.0.0.1 — the feature must never leak onto a LAN by
// default. Anything else must be an explicit host:port (":" form is refused
// with a hint, because ":9001" silently means "all interfaces" in Go).
func reverseListenAddr(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", errors.New("listen spec is empty")
	}
	if isAllDigits(spec) {
		port, err := strconv.Atoi(spec)
		if err != nil || port < 0 || port > 65535 {
			return "", fmt.Errorf("listen port %q out of range 0-65535", spec)
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
	}
	host, portStr, err := net.SplitHostPort(spec)
	if err != nil {
		return "", fmt.Errorf("listen address %q must be LPORT or host:LPORT: %w", spec, err)
	}
	if host == "" {
		return "", fmt.Errorf("listen address %q has no host; write it explicitly (127.0.0.1:%s for loopback-only, 0.0.0.0:%s to expose on the LAN)", spec, portStr, portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", fmt.Errorf("listen port %q is not numeric: %w", portStr, err)
	}
	if port < 0 || port > 65535 {
		return "", fmt.Errorf("listen port %q out of range 0-65535", portStr)
	}
	return spec, nil
}

// isAllDigits reports whether s is a non-empty run of decimal digits — the
// "bare LPORT" form of -reverse-listen.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseReverseForwards zips the -reverse-listen and -reverse-target CSV lists
// into validated pairs. Mismatched or malformed input fails loudly at parse
// time: a half-configured reverse tunnel would either silently not listen or
// push LAN conns at the wrong target.
func parseReverseForwards(listens, targets string) ([]reverseForward, error) {
	lst := splitFlagCSV(listens)
	tgt := splitFlagCSV(targets)
	if len(lst) == 0 && len(tgt) == 0 {
		return nil, nil
	}
	if len(lst) == 0 {
		return nil, errors.New("-reverse-target is set but -reverse-listen is empty")
	}
	if len(tgt) == 0 {
		return nil, errors.New("-reverse-listen is set but -reverse-target is empty")
	}
	if len(lst) != len(tgt) {
		return nil, fmt.Errorf("-reverse-listen has %d entries but -reverse-target has %d; pair them 1:1", len(lst), len(tgt))
	}
	fwds := make([]reverseForward, 0, len(lst))
	seen := make(map[string]struct{}, len(lst))
	for i := range lst {
		listenAddr, err := reverseListenAddr(lst[i])
		if err != nil {
			return nil, fmt.Errorf("-reverse-listen %q: %w", lst[i], err)
		}
		if _, dup := seen[listenAddr]; dup {
			return nil, fmt.Errorf("-reverse-listen %q duplicates %q", lst[i], listenAddr)
		}
		seen[listenAddr] = struct{}{}
		host, port, err := gproxy.ParseTarget(tgt[i])
		if err != nil {
			return nil, fmt.Errorf("-reverse-target %q: %w", tgt[i], err)
		}
		fwds = append(fwds, reverseForward{
			listenAddr: listenAddr,
			target:     net.JoinHostPort(host, strconv.Itoa(port)),
		})
	}
	return fwds, nil
}

// parseCIDRList parses -reverse-allow-cidr: CSV of bare IPs (→ /32 or /128)
// and CIDR prefixes. An empty raw value yields an empty (meaning "unfiltered")
// list; malformed entries are a hard error so a typo cannot silently widen
// the permitted source set.
func parseCIDRList(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("allow list entry %q is not an IP address or CIDR", entry)
			}
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				bits = 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("allow list entry %q: %w", entry, err)
		}
		out = append(out, ipNet)
	}
	return out, nil
}

// reverseSourceAllowed reports whether a LAN host may connect to a reverse
// listener. An empty allow list accepts any source that can reach the bound
// address (safe because the default bind is loopback-only); a non-TCP peer
// address is always refused when a list is set.
func reverseSourceAllowed(allow []*net.IPNet, addr net.Addr) bool {
	if len(allow) == 0 {
		return true
	}
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.IP == nil {
		return false
	}
	for _, ipNet := range allow {
		if ipNet.Contains(tcp.IP) {
			return true
		}
	}
	return false
}

// reverseOpenError carries the server's definitive rconnect refusal ("ERR
// denied", "ERR closed", "ERR capacity", ...). Unlike a DNS transport error
// it is terminal: the server decided — and consumed the open — so neither
// retransmitting the QNAME nor sending a teardown aclose helps.
type reverseOpenError struct{ reply string }

func (e *reverseOpenError) Error() string { return "rconnect refused: " + e.reply }

// agentReverseConnect asks the server to dial target (TIER F) and returns the
// compact-wire (v5) slot alias the reply granted ("" when the server kept the
// full-cid wire shape).
//
// Wire: cid . <target b32 labels> . "v5" . <ts> . <token> . rconnect . <domain>
// The agent mints the cid, so the per-tunnel session keys are derivable on
// both sides before the first query; "v5" asks for a slot like the aopen
// handshake does. The rconnect handler is idempotent (one target dial per
// cid, byte-identical replies on retransmits), so the resolver's DNS-level
// retries reuse these exact args safely.
func agentReverseConnect(cfg config, resolver *txtResolver, cid, target string) (string, error) {
	return agentReverseConnectUntil(cfg, resolver, cid, target, time.Now().Add(reverseOpenTimeout))
}

func agentReverseConnectUntil(cfg config, resolver *txtResolver, cid, target string, deadline time.Time) (string, error) {
	host, port, err := gproxy.ParseTarget(target)
	if err != nil {
		return "", err
	}
	targetLabels, err := gproxy.EncodeTarget(host, port)
	if err != nil {
		return "", err
	}
	args := make([]string, 0, len(targetLabels)+2)
	args = append(args, cid)
	args = append(args, targetLabels...)
	args = append(args, "v5")
	resp, err := resolver.queryNamesUntil(authenticatedNames(cfg, "rconnect", args), deadline)
	if err != nil {
		return "", err
	}
	resp = strings.TrimSpace(resp)
	switch {
	case resp == "OK":
		return "", nil
	case strings.HasPrefix(resp, "OK "):
		slot := strings.TrimSpace(strings.TrimPrefix(resp, "OK "))
		if gproxy.ValidWireSlot(slot) {
			return slot, nil
		}
		return "", fmt.Errorf("unexpected rconnect slot: %q", resp)
	case strings.HasPrefix(resp, "ERR "):
		return "", &reverseOpenError{reply: resp}
	default:
		return "", fmt.Errorf("unexpected rconnect response: %q", resp)
	}
}

// reverseServeFunc bridges one LAN conn through the DNS tunnel to the
// server-side target. Production passes handleReverseStream; tests
// substitute a stub that holds/releases the tunnel slot deterministically.
type reverseServeFunc func(ctx context.Context, cfg config, resolver *txtResolver, lan net.Conn, target string)

// reverseQueueRetry is the backstop cadence for queued waiters re-checking
// the budget. Slot release on the reverse path already hands slots to the
// queue head directly (zero-latency); this ticker only catches budget that
// frees OUTSIDE that path (a SOCKS tunnel ending drops the shared counter
// without looking at the queue). It is not a synchronization mechanism for
// tests — the tests drive slot hand-off via the release path.
const reverseQueueRetry = 250 * time.Millisecond

// reverseWaiter states, guarded by reverseAcceptQueue.mu.
type reverseWaiterState int

const (
	reverseWaiterQueued reverseWaiterState = iota
	reverseWaiterGranted
	reverseWaiterAbandoned
)

// reverseWaiter is one LAN conn parked in the queue. grant (buffered, 1) is
// only the wake-up; the authoritative decision is state under the queue lock.
type reverseWaiter struct {
	grant chan struct{}
	state reverseWaiterState
}

// reverseAcceptQueue is the O4 bounded wait queue in front of -max-conn.
//
// WHY BOUNDED: the listener cannot "pause" Accept without growing a kernel
// backlog of conns it may never serve, so a short burst is absorbed here —
// a fixed handful of sockets waiting a fixed handful of seconds — and the
// accept loop keeps draining the kernel, refusing overflow politely. The
// queue deliberately does NOT: hold back more than size conns, let parked
// conns count against -max-conn (they hold no live slot while waiting), or
// ever push live above maxConn (slot grants go through tryAcquireSlot CAS).
// FIFO: waiters are served strictly in arrival order and a fresh conn never
// jumps the queue — when the queue is non-empty even a free slot goes to the
// head waiter first.
type reverseAcceptQueue struct {
	mu      sync.Mutex
	waiters []*reverseWaiter
	live    *atomic.Int64
	maxConn int
	size    int           // bounded waiter capacity per listener; 0 = no queue
	wait    time.Duration // bounded per-conn wait; 0 = no queue
	closed  bool
	stopCh  chan struct{}
}

// newReverseAcceptQueue builds a queue bound to the shared live-tunnel
// counter (the same budget SOCKS pulses). size/wait <= 0 disable queueing:
// the accept path then behaves exactly like TIER F did — refuse instantly at
// the limit.
func newReverseAcceptQueue(live *atomic.Int64, maxConn, size int, wait time.Duration) *reverseAcceptQueue {
	if size < 0 {
		size = 0
	}
	if wait < 0 {
		wait = 0
	}
	return &reverseAcceptQueue{
		live:    live,
		maxConn: maxConn,
		size:    size,
		wait:    wait,
		stopCh:  make(chan struct{}),
	}
}

// enabled reports whether queueing is active at all.
func (q *reverseAcceptQueue) enabled() bool { return q.size > 0 && q.wait > 0 }

// isClosed reports whether stop/close has torn the queue down.
func (q *reverseAcceptQueue) isClosed() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

// pending reports how many conns are parked — test/observability accessor.
func (q *reverseAcceptQueue) pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.waiters)
}

// takeNow is the fast path: grab a budget slot outright when the queue is
// empty and the budget has room. With queued waiters it refuses even when
// budget is free — the head waiter owns the next slot (strict FIFO).
func (q *reverseAcceptQueue) takeNow() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.waiters) > 0 {
		return false
	}
	return tryAcquireSlot(q.live, q.maxConn)
}

// enqueue parks a waiter at the queue tail. false means "no room" (or
// queueing disabled / queue closing): the caller must refuse politely.
func (q *reverseAcceptQueue) enqueue(w *reverseWaiter) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || !q.enabled() || len(q.waiters) >= q.size {
		return false
	}
	q.waiters = append(q.waiters, w)
	// A SOCKS-side release may have opened budget while we were parking;
	// drain it now so nobody waits on a slot that is already there.
	q.dispatchLocked()
	return true
}

// release returns one held tunnel slot: either to the head waiter (direct
// hand-off — live stays counted, the slot transfers) or back to the shared
// budget. Every served stream calls this exactly once.
func (q *reverseAcceptQueue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiters) > 0 {
		q.grantHeadLocked()
		return
	}
	q.live.Add(-1)
}

// dispatch hands free budget to queued waiters, oldest first. It runs from
// the enqueue path and from the waiters' backstop ticker.
func (q *reverseAcceptQueue) dispatch() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dispatchLocked()
}

func (q *reverseAcceptQueue) dispatchLocked() {
	for !q.closed && len(q.waiters) > 0 && tryAcquireSlot(q.live, q.maxConn) {
		q.grantHeadLocked()
	}
}

// grantHeadLocked hands one already-counted slot to the oldest waiter.
func (q *reverseAcceptQueue) grantHeadLocked() {
	w := q.waiters[0]
	q.waiters = q.waiters[1:]
	w.state = reverseWaiterGranted
	w.grant <- struct{}{} // buffered: never blocks
}

// giveUp lets a waiter abandon its queue place. granted=true means the slot
// landed in the race: the caller now owns one counted slot and must run the
// stream or return it via release. granted=false means the waiter left with
// nothing (and the queue saw no slot consumed).
func (q *reverseAcceptQueue) giveUp(w *reverseWaiter) (granted bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch w.state {
	case reverseWaiterGranted:
		return true
	case reverseWaiterQueued:
		w.state = reverseWaiterAbandoned
		for i, cand := range q.waiters {
			if cand == w {
				q.waiters = append(q.waiters[:i], q.waiters[i+1:]...)
				break
			}
		}
	}
	return false
}

// close tears the queue down: every parked waiter is abandoned and woken via
// stopCh so shutdown never strands a queued conn (or its goroutine).
func (q *reverseAcceptQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.stopCh)
	for _, w := range q.waiters {
		w.state = reverseWaiterAbandoned
	}
	q.waiters = nil
}

// tryAcquireSlot reserves one live tunnel slot, never exceeding maxConn. The
// CAS loop keeps -max-conn a hard ceiling for the queue path even when
// arrivals race each other: the queue can only move live up to the limit,
// parked conns included (they count nothing).
func tryAcquireSlot(live *atomic.Int64, maxConn int) bool {
	for {
		cur := live.Load()
		if cur >= int64(maxConn) {
			return false
		}
		if live.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// startReverseListeners binds every -reverse-listen endpoint and serves LAN
// conns onto reverse tunnels until ctx is cancelled or stop is called. All
// binds happen up front so a misconfiguration (port in use) fails the agent
// at startup instead of leaving a half-listening forward set. addrs[i] is the
// bound "host:port" of forwards[i] (which differs from the request only for
// ephemeral ":0" ports). Streams share the caller's live-tunnel counter and
// WaitGroup: reverse conns consume the same -max-conn budget as SOCKS
// tunnels, so LAN bursts cannot starve operator traffic (and vice versa).
func startReverseListeners(ctx context.Context, cfg config, resolver *txtResolver, forwards []reverseForward, allow []*net.IPNet, live *atomic.Int64, wg *sync.WaitGroup) (stop func(), addrs []string, err error) {
	return startReverseListenersServing(ctx, cfg, resolver, forwards, allow, live, wg, handleReverseStream)
}

// startReverseListenersServing is startReverseListeners with the stream
// handler injected (tests pin the queue semantics with a stub instead of the
// full DNS-tunnel machinery).
func startReverseListenersServing(ctx context.Context, cfg config, resolver *txtResolver, forwards []reverseForward, allow []*net.IPNet, live *atomic.Int64, wg *sync.WaitGroup, serve reverseServeFunc) (stop func(), addrs []string, err error) {
	listeners := make([]net.Listener, 0, len(forwards))
	queues := make([]*reverseAcceptQueue, 0, len(forwards))
	closeAll := func() {
		for _, q := range queues {
			q.close()
		}
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}
	for _, fwd := range forwards {
		ln, err := net.Listen("tcp", fwd.listenAddr)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("reverse listen %s: %w", fwd.listenAddr, err)
		}
		listeners = append(listeners, ln)
	}
	addrs = make([]string, len(listeners))
	for i, ln := range listeners {
		addrs[i] = ln.Addr().String()
	}
	var stopped sync.Once
	stop = func() {
		stopped.Do(closeAll)
	}
	for i, ln := range listeners {
		fwd := forwards[i]
		q := newReverseAcceptQueue(live, cfg.maxConn, cfg.reverseQueue, cfg.reverseQueueWait)
		queues = append(queues, q)
		go reverseAcceptLoop(ctx, cfg, resolver, ln, fwd, allow, live, wg, q, serve)
	}
	return stop, addrs, nil
}

// reverseAcceptLoop accepts LAN conns on one forward and spawns one reverse
// tunnel per conn. Checks run cheapest-first: the source allow-list at accept
// time (before anything may queue), then the budget. On saturation the conn
// may park in the bounded wait queue (see reverseAcceptQueue) instead of
// being refused instantly; parking happens in its own goroutine so Accept is
// never paused and no kernel backlog grows. Off-allowlist, overflow and
// timed-out conns are closed immediately with a stderr line — the queue only
// ever adds a bounded delay to the refusal, never hides it.
func reverseAcceptLoop(ctx context.Context, cfg config, resolver *txtResolver, ln net.Listener, fwd reverseForward, allow []*net.IPNet, live *atomic.Int64, wg *sync.WaitGroup, q *reverseAcceptQueue, serve reverseServeFunc) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return
		default:
		}
		if !reverseSourceAllowed(allow, conn.RemoteAddr()) {
			fmt.Fprintf(os.Stderr, "reverse listen %s: refused source %s (not in -reverse-allow-cidr)\n", fwd.listenAddr, conn.RemoteAddr())
			_ = conn.Close()
			continue
		}
		if q.takeNow() {
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer q.release()
				serve(ctx, cfg, resolver, conn, fwd.target)
			}(conn)
			continue
		}
		w := &reverseWaiter{grant: make(chan struct{}, 1)}
		if !q.enqueue(w) {
			switch {
			case q.isClosed():
				fmt.Fprintf(os.Stderr, "reverse listen %s: dropped %s: reverse listener stopping\n", fwd.listenAddr, conn.RemoteAddr())
			case q.enabled():
				fmt.Fprintf(os.Stderr, "reverse listen %s: refused %s: -max-conn %d reached and the %d-slot wait queue is full\n", fwd.listenAddr, conn.RemoteAddr(), cfg.maxConn, q.size)
			default:
				fmt.Fprintf(os.Stderr, "reverse listen %s: refused %s: -max-conn %d reached\n", fwd.listenAddr, conn.RemoteAddr(), cfg.maxConn)
			}
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(conn net.Conn, w *reverseWaiter) {
			defer wg.Done()
			waitReverseSlot(ctx, cfg, resolver, q, w, conn, fwd, serve)
		}(conn, w)
	}
}

// waitReverseSlot parks one LAN conn in the bounded queue until a slot is
// granted (run the stream), the wait expires or the listener/agent stops
// (close the conn with a stderr line). Whichever branch ends the wait, the
// goroutine exits with its wg accounting balanced and the conn closed or
// served — shutdown can never strand it.
func waitReverseSlot(ctx context.Context, cfg config, resolver *txtResolver, q *reverseAcceptQueue, w *reverseWaiter, conn net.Conn, fwd reverseForward, serve reverseServeFunc) {
	timer := time.NewTimer(q.wait)
	defer timer.Stop()
	retry := time.NewTicker(reverseQueueRetry)
	defer retry.Stop()
	for {
		select {
		case <-w.grant:
			if ctx.Err() != nil {
				// Shutting down: hand the slot straight back rather than
				// starting a stream nobody asked for.
				q.release()
				_ = conn.Close()
				return
			}
			defer q.release()
			serve(ctx, cfg, resolver, conn, fwd.target)
			return
		case <-ctx.Done():
			if q.giveUp(w) {
				q.release()
			}
			fmt.Fprintf(os.Stderr, "reverse listen %s: dropped %s: agent stopping while waiting for a -max-conn slot\n", fwd.listenAddr, conn.RemoteAddr())
			_ = conn.Close()
			return
		case <-q.stopCh:
			if q.giveUp(w) {
				q.release()
			}
			fmt.Fprintf(os.Stderr, "reverse listen %s: dropped %s: reverse listener stopping while waiting for a -max-conn slot\n", fwd.listenAddr, conn.RemoteAddr())
			_ = conn.Close()
			return
		case <-timer.C:
			if q.giveUp(w) {
				// A slot landed in the race with the timeout — serve it,
				// FIFO order is already settled (we were the head).
				defer q.release()
				serve(ctx, cfg, resolver, conn, fwd.target)
				return
			}
			fmt.Fprintf(os.Stderr, "reverse listen %s: refused %s: gave up after %s waiting for a -max-conn slot\n", fwd.listenAddr, conn.RemoteAddr(), q.wait)
			_ = conn.Close()
			return
		case <-retry.C:
			// Backstop only: budget freed outside the reverse release path
			// (a SOCKS tunnel ending) does not reach the queue on its own.
			q.dispatch()
		}
	}
}

// handleReverseStream bridges one LAN conn through the DNS tunnel to the
// server-side target: rconnect opens the remote dial, then the untouched
// runBidirectionalTunnel pumps bytes. Teardown mirrors handleTunnelContext —
// EOF in either direction half-closes the other (E2 eof-marker), and aclose
// frees the server's tunnel exactly once. The phase counter makes the pause
// visible to tests: while the server is down, a stream sits mid-transfer
// (not closed) instead of erroring out.
func handleReverseStream(parent context.Context, cfg config, resolver *txtResolver, lan net.Conn, target string) {
	defer lan.Close()
	// Шаг G: same tuning as the SOCKS path's upstream — interactive echoes
	// must not wait for Nagle on the LAN-facing socket.
	if tc, ok := lan.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	cid, err := gproxy.NewCID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "reverse stream to %s: mint cid: %v\n", target, err)
		return
	}
	aead, err := gproxy.SessionAEAD(cfg.pass, cid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reverse stream cid=%s: session key: %v\n", cid, err)
		return
	}
	compressor, err := gproxy.GetCompressor()
	if err != nil {
		fmt.Fprintf(os.Stderr, "reverse stream cid=%s: compressor: %v\n", cid, err)
		return
	}
	// Same budget gate as handleTunnelContext, checked BEFORE the remote
	// dial: with a domain too long for the QNAME budget the transfer could
	// not run correctly, so don't make the server open a target conn that we
	// would immediately tear down.
	worstBuf := cfg.maxWritePlaintextBytes(8, 10, 8) - 1
	if worstBuf < 16 {
		fmt.Fprintf(os.Stderr, "domain %q too long: axchg plaintext budget is %d bytes, need at least 16\n", cfg.domain, worstBuf)
		return
	}

	ts := &tunnelSession{
		aead:       aead,
		sessionKey: protocol.DeriveSessionKey(cfg.pass, cid),
		compressor: compressor,
	}
	slot, err := agentReverseConnect(cfg, resolver, cid, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rconnect cid=%s target=%s: %v\n", cid, target, err)
		var openErr *reverseOpenError
		if !errors.As(err, &openErr) {
			// Ambiguous: the request may have reached the server even though
			// no reply did. aclose on an unknown cid is a safe no-op, and it
			// prevents a stuck server-side target socket from outliving us.
			_ = agentClose(cfg, resolver, ts, cid)
		}
		return
	}
	ts.slot = slot
	cfg.metrics.streamOpened()
	defer cfg.metrics.streamClosed()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := ctx.Done()
	stop := cancel

	runBidirectionalTunnel(cfg, tuningForCfg(cfg), resolver, ts, cid, lan, done, stop)

	_ = lan.Close()
	_ = agentClose(cfg, resolver, ts, cid)
}
