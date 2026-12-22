package main

import (
	"context"
	"flag"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TIER F O4 — bounded accept queue for the reverse listeners. When the shared
// -max-conn budget is saturated, a well-behaved LAN conn waits in a *bounded*
// FIFO queue for a short while instead of being refused instantly; a burst of
// two-three simultaneous conns is thus absorbed without growing any backlog.
// These tests pin the queue semantics against reverseAcceptLoop with a stub
// stream handler so slot lifetimes are fully test-controlled (no DNS sleeps):
//
//	(а) burst under saturation is served FIFO as slots free; waiters hold no
//	    live slots while queued and a new arrival never jumps the queue —
//	    even when the budget is freed outside the reverse path (SOCKS),
//	(б) queue overflow is refused politely (closed conn), no goroutine leak,
//	(в) waiting past the timeout closes the conn with a reason and the
//	    timed-out waiter holds no slot afterwards,
//	(г) ctx cancel / listener stop wakes and closes every waiter, wg converges,
//	(д) -reverse-allow-cidr is checked at accept time, BEFORE the queue.

// reverseQueueStubServer is the stub stream handler: it announces each served
// conn's client-side address on served (FIFO evidence) and blocks until the
// test releases the slot or the ctx shuts everything down.
type reverseQueueStubServer struct {
	served  chan string
	release chan struct{}
}

func (s *reverseQueueStubServer) serve(ctx context.Context, cfg config, resolver *txtResolver, conn net.Conn, target string) {
	s.served <- conn.RemoteAddr().String()
	select {
	case <-s.release:
	case <-ctx.Done():
	}
	_ = conn.Close()
}

// reverseQueueHarness runs reverseAcceptLoop on a 127.0.0.1 listener with a
// test-owned budget counter and queue, so tests can inspect pending state and
// fake budget holders (the SOCKS side) deterministically.
type reverseQueueHarness struct {
	t      *testing.T
	addr   string
	live   *atomic.Int64
	q      *reverseAcceptQueue
	stub   *reverseQueueStubServer
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func startReverseQueueHarness(t *testing.T, maxConn, queueSize int, wait time.Duration, allow []*net.IPNet) *reverseQueueHarness {
	t.Helper()
	cfg := config{
		domain:           "files.test",
		pass:             "queue-test-secret",
		maxConn:          maxConn,
		reverseQueue:     queueSize,
		reverseQueueWait: wait,
		protocolMode:     &atomic.Int32{},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &reverseQueueHarness{
		t:      t,
		addr:   ln.Addr().String(),
		live:   new(atomic.Int64),
		stub:   &reverseQueueStubServer{served: make(chan string, 16), release: make(chan struct{})},
		cancel: cancel,
	}
	h.q = newReverseAcceptQueue(h.live, maxConn, queueSize, wait)
	fwd := reverseForward{listenAddr: h.addr, target: "127.0.0.1:1"}
	// The accept loop itself is not wg-tracked (production matches: it ends
	// with the listener, closed by the cleanup below); every stream/waiter
	// goroutine it spawns IS, exactly like tunnelWG in runAgentWithContext.
	go reverseAcceptLoop(ctx, cfg, nil, ln, fwd, allow, h.live, &h.wg, h.q, h.stub.serve)
	t.Cleanup(func() {
		_ = ln.Close()
		h.q.close()
		cancel()
		h.waitWG()
	})
	return h
}

// waitWG converges on the accept machinery's goroutines — the leak check for
// every scenario (queue waiters must never outlive stop/cancel).
func (h *reverseQueueHarness) waitWG() {
	h.t.Helper()
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		h.t.Error("accept-queue goroutines did not converge (leak)")
	}
}

// waitPending blocks until the queue holds exactly want waiters — state-based
// sync, so accept order (and hence FIFO order) is known without sleeps.
func (h *reverseQueueHarness) waitPending(want int) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := h.q.pending(); got == want {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("queue pending=%d, want %d", h.q.pending(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// clientConn is one dialed LAN conn plus its client-side address (which is
// what the stub server observes as conn.RemoteAddr()).
type clientConn struct {
	net.Conn
	local string
}

func (h *reverseQueueHarness) dial() *clientConn {
	h.t.Helper()
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	return &clientConn{Conn: c, local: c.LocalAddr().String()}
}

func (h *reverseQueueHarness) expectServed(want string) {
	h.t.Helper()
	select {
	case got := <-h.stub.served:
		if got != want {
			h.t.Fatalf("served %s, want %s (FIFO broken)", got, want)
		}
	case <-time.After(10 * time.Second):
		h.t.Fatalf("conn %s was never served (starved? leak?)", want)
	}
}

// expectServedAny reads len(want) served events and compares them as a set —
// for phases where start order carries no meaning (initial fill).
func (h *reverseQueueHarness) expectServedAny(want ...string) {
	h.t.Helper()
	remaining := make(map[string]bool, len(want))
	for _, w := range want {
		remaining[w] = true
	}
	for range want {
		select {
		case got := <-h.stub.served:
			if !remaining[got] {
				h.t.Fatalf("served unexpected %s (want one of %v)", got, want)
			}
			delete(remaining, got)
		case <-time.After(10 * time.Second):
			h.t.Fatalf("only %d of %v were served (starved?)", len(want)-len(remaining), want)
		}
	}
}

// expectClosed asserts the politerefusal outcome: the peer closed our conn.
func (c *clientConn) expectClosed(t *testing.T) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1)
	n, err := c.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("refused conn still alive (read n=%d err=%v)", n, err)
	}
}

func (h *reverseQueueHarness) freeBudget(n int) {
	h.t.Helper()
	// Simulates the SOCKS (poll-loop) side of the shared budget releasing
	// slots outside the reverse release path.
	h.live.Add(int64(-n))
}

// TestReverseAcceptQueueBurstFIFO is scenario (а): a burst of waiters under a
// saturated budget is served in arrival order as slots free; while queued the
// waiters hold no live slots; a brand-new arrival joins the tail even when the
// budget frees concurrently (no queue jumping, including SOCKS-freed slots).
func TestReverseAcceptQueueBurstFIFO(t *testing.T) {
	h := startReverseQueueHarness(t, 2, 4, 30*time.Second, nil)

	// Fill the whole budget with two active streams (their start order is
	// scheduler noise; FIFO only applies to queued waiters).
	a, b := h.dial(), h.dial()
	h.expectServedAny(a.local, b.local)
	if got := h.live.Load(); got != 2 {
		t.Fatalf("live=%d after fill, want 2", got)
	}

	// Burst: three conns arrive at a saturated budget and queue up. Each dial
	// is confirmed queued before the next one, so FIFO order is w1,w2,w3 by
	// construction — not by scheduler luck.
	w1 := h.dial()
	h.waitPending(1)
	w2 := h.dial()
	h.waitPending(2)
	w3 := h.dial()
	h.waitPending(3)
	// Requirement: queued conns occupy NO live slots, whatever the queue depth.
	if got := h.live.Load(); got != 2 {
		t.Fatalf("live=%d with 3 queued waiters, want 2 (waiters must hold no slots)", got)
	}

	// One slot frees -> exactly the FIRST waiter is served (FIFO).
	h.stub.release <- struct{}{}
	h.expectServed(w1.local)
	h.waitPending(2)
	if got := h.live.Load(); got != 2 {
		t.Fatalf("live=%d after hand-off, want 2 (slot must transfer, not double-count)", got)
	}

	// The budget is now freed from OUTSIDE the reverse path (a SOCKS tunnel
	// finished): a brand-new arrival must NOT jump ahead of w2/w3.
	h.freeBudget(1)
	w4 := h.dial()
	h.expectServed(w2.local) // head of the queue wins, w4 goes to the tail
	h.waitPending(2)         // w3, w4
	if got := h.live.Load(); got != 2 {
		t.Fatalf("live=%d after taking the freed slot, want 2", got)
	}

	// Remaining slots free in order: w3 then w4.
	h.stub.release <- struct{}{}
	h.expectServed(w3.local)
	h.stub.release <- struct{}{}
	h.expectServed(w4.local)
	h.waitPending(0)
	if got := h.live.Load(); got != 2 {
		t.Fatalf("live=%d at steady state, want 2", got)
	}
}

// TestReverseAcceptQueueOverflowRefusesPolitely is scenario (б): the queue is
// bounded — the (size+1)-th waiter is closed immediately, the queued ones are
// untouched, and no waiter goroutine leaks on shutdown.
func TestReverseAcceptQueueOverflowRefusesPolitely(t *testing.T) {
	h := startReverseQueueHarness(t, 1, 2, 60*time.Second, nil)

	hold := h.dial()
	h.expectServed(hold.local)

	q1 := h.dial()
	h.waitPending(1)
	q2 := h.dial()
	h.waitPending(2)

	extra := h.dial()
	extra.expectClosed(t) // bounded queue: politely refused, not hidden in a backlog
	h.waitPending(2)      // the refused conn never joined

	// The queued pair still gets service afterwards (the refusal did not
	// disturb the queue).
	h.stub.release <- struct{}{}
	h.expectServed(q1.local)
	h.stub.release <- struct{}{}
	h.expectServed(q2.local)
	h.waitPending(0)
}

// TestReverseAcceptQueueWaitTimeout is scenario (в): a waiter that outlives
// the queue wait is closed with a clear reason and ends up holding no slot —
// the freed budget must go to fresh conns, not to the dead waiter.
func TestReverseAcceptQueueWaitTimeout(t *testing.T) {
	h := startReverseQueueHarness(t, 1, 4, 250*time.Millisecond, nil)

	hold := h.dial()
	h.expectServed(hold.local)

	w := h.dial()
	h.waitPending(1)

	w.expectClosed(t) // event-based: the close IS the timeout's observable effect
	h.waitPending(0)  // the timed-out waiter left the queue
	if got := h.live.Load(); got != 1 {
		t.Fatalf("live=%d after timeout, want 1 (timed-out waiter must hold no slot)", got)
	}

	// Slot freed afterwards goes to a fresh conn immediately.
	h.stub.release <- struct{}{}
	fresh := h.dial()
	h.expectServed(fresh.local)
	h.waitPending(0)
}

// TestReverseAcceptQueueStopWakesWaitersCtx is scenario (г), cancel branch:
// cancelling the accept ctx wakes, closes and reaps every queued waiter.
func TestReverseAcceptQueueStopWakesWaitersCtx(t *testing.T) {
	h := startReverseQueueHarness(t, 1, 4, 60*time.Second, nil)

	hold := h.dial()
	h.expectServed(hold.local)
	waiters := make([]*clientConn, 3)
	for i := range waiters {
		waiters[i] = h.dial() // one at a time: park order known, no accept races
		h.waitPending(i + 1)
	}

	h.cancel()
	for _, w := range waiters {
		w.expectClosed(t)
	}
	h.waitPending(0)
	h.waitWG() // every waiter goroutine accounted for and gone
}

// TestReverseAcceptQueueStopWakesWaitersListenerStop is scenario (г), stop
// branch: the stop() returned by startReverseListeners must wake and close
// the queued waiters too (the product shutdown path cancels ctx later, but
// stop alone must already converge).
func TestReverseAcceptQueueStopWakesWaitersListenerStop(t *testing.T) {
	cfg := config{
		domain:           "files.test",
		pass:             "queue-test-secret",
		maxConn:          1,
		reverseQueue:     4,
		reverseQueueWait: time.Minute,
		protocolMode:     &atomic.Int32{},
	}
	stub := &reverseQueueStubServer{served: make(chan string, 16), release: make(chan struct{})}
	forwards := []reverseForward{{listenAddr: "127.0.0.1:0", target: "127.0.0.1:1"}}
	live := new(atomic.Int64)
	live.Store(1) // budget saturated by an outside holder
	var wg sync.WaitGroup
	stop, addrs, err := startReverseListenersServing(context.Background(), cfg, nil, forwards, nil, live, &wg, stub.serve)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	c1, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	// Two queued waiters (state sync via the closed conns after stop).
	stop()

	for _, c := range []net.Conn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 1)
		if n, err := c.Read(buf); n != 0 || err == nil {
			t.Fatalf("waiter survived stop() (read n=%d err=%v)", n, err)
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("waiter goroutines did not converge after stop() (leak)")
	}
}

// TestReverseAcceptQueueAllowListBeforeQueue is scenario (д): the source
// allow-list is enforced at accept time — an off-allowlist conn is refused
// even when the queue is empty and the budget saturated, and it must never
// occupy a queue slot (cheap check first, as the order-of-checks requires).
func TestReverseAcceptQueueAllowListBeforeQueue(t *testing.T) {
	allow, err := parseCIDRList("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	h := startReverseQueueHarness(t, 1, 4, 60*time.Second, allow)
	h.live.Store(1) // saturated budget: anything accepted would have to queue

	// 127.0.0.1 is NOT in 10.0.0.0/8 -> refused before the queue.
	off := h.dial()
	// Direction of the check proven by the queue state: nothing was queued.
	off.expectClosed(t)
	h.waitPending(0)

	// Positive control: with no allow list the same conn queues under the
	// same budget pressure (the refusal above really was the allow check).
	h2 := startReverseQueueHarness(t, 1, 4, 60*time.Second, nil)
	h2.live.Store(1)
	h2.dial()
	h2.waitPending(1)
}

// TestReverseAcceptQueueDisabledKeepsInstantRefusal pins the rollback knob:
// with -reverse-queue 0 (or a zero wait) the accept path behaves exactly like
// TIER F did — saturated budget refuses the conn instantly with the original
// message semantics and nothing is ever queued.
func TestReverseAcceptQueueDisabledKeepsInstantRefusal(t *testing.T) {
	h := startReverseQueueHarness(t, 1, 0, 0, nil)

	hold := h.dial()
	h.expectServed(hold.local)

	extra := h.dial()
	extra.expectClosed(t) // no waiting, no queueing: the TIER F refusal
	h.waitPending(0)
	if got := h.live.Load(); got != 1 {
		t.Fatalf("live=%d, want 1 (disabled queue must not touch the budget)", got)
	}
}

// TestParseFlagsReverseQueueDefaults pins the queue knob defaults and
// sanitization: per-listener bounded slots, bounded wait, and the kill switch
// (-reverse-queue 0 restores the old refuse-instantly behaviour).
func TestParseFlagsReverseQueueDefaults(t *testing.T) {
	saved := os.Args
	savedFlag := flag.CommandLine
	t.Cleanup(func() {
		os.Args = saved
		flag.CommandLine = savedFlag
	})
	parse := func(args ...string) config {
		os.Args = append([]string{"agent", "-d", "example.com", "-p", "k"}, args...)
		flag.CommandLine = flag.NewFlagSet("agent", flag.ContinueOnError)
		flag.CommandLine.SetOutput(io.Discard)
		return parseFlags()
	}
	cfg := parse()
	if cfg.reverseQueue != 4 {
		t.Fatalf("default reverse-queue drift: %d, want 4", cfg.reverseQueue)
	}
	if cfg.reverseQueueWait != 8*time.Second {
		t.Fatalf("default reverse-queue-wait drift: %s, want 8s", cfg.reverseQueueWait)
	}
	cfg = parse("-reverse-queue", "999")
	if cfg.reverseQueue != 64 {
		t.Fatalf("reverse-queue should clamp to 64, got %d", cfg.reverseQueue)
	}
	cfg = parse("-reverse-queue", "0", "-reverse-queue-wait", "0s")
	if cfg.reverseQueue != 0 {
		t.Fatalf("reverse-queue 0 must stay 0 (old behaviour switch), got %d", cfg.reverseQueue)
	}
	if cfg.reverseQueueWait != 0 {
		t.Fatalf("reverse-queue-wait 0s must stay 0, got %s", cfg.reverseQueueWait)
	}
	cfg = parse("-reverse-queue-wait", "-1s")
	if cfg.reverseQueueWait != 0 {
		t.Fatalf("negative reverse-queue-wait should clamp to 0, got %s", cfg.reverseQueueWait)
	}
}
