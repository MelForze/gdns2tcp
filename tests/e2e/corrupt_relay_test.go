package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// corruptRelay is the "live wire fuzzing" counterpart of lossyRelay: instead
// of dropping every Nth DNS packet it feeds deterministic garbage back into
// whichever side is being tested, so the agent's and server's real parsers run
// over hostile input in a real transfer instead of only under unit fuzzing.
//
// Corruption styles cycle by packet counter (truncated datagrams, an emptied
// packet, a flipped transaction ID, mutated header flags/rcode, a deep payload
// byte flip inside the AEAD blob) — all deterministic, so any failure
// reproduces exactly.
type corruptRelay struct {
	port            string
	serverAddr      string
	corruptNthResp  int
	corruptNthQuery int
	disabled        atomic.Bool

	mu           sync.Mutex
	respSeen     int
	querySeen    int
	respCorrupt  int
	queryCorrupt int

	wg       sync.WaitGroup
	stopOnce sync.Once
	ln       net.PacketConn
}

func startCorruptRelay(t *testing.T, serverAddr string, corruptNthResp, corruptNthQuery int) *corruptRelay {
	t.Helper()
	port := freeUDPPort(t)
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	r := &corruptRelay{
		port:            fmt.Sprint(port),
		serverAddr:      serverAddr,
		corruptNthResp:  corruptNthResp,
		corruptNthQuery: corruptNthQuery,
		ln:              pc,
	}
	t.Cleanup(r.stop)
	r.wg.Add(1)
	go r.serve(pc)
	return r
}

// corruptedCounts reports how many packets of each direction were actually
// garbled, so a test can prove the fuzzing was not vacuous.
func (r *corruptRelay) corruptedCounts() (resp, query int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.respCorrupt, r.queryCorrupt
}

// setDisabled lets a test toggle corruption off mid-run (some recovery
// scenarios start hostile, then heal).
func (r *corruptRelay) setDisabled(v bool) { r.disabled.Store(v) }

func (r *corruptRelay) stop() {
	r.stopOnce.Do(func() { _ = r.ln.Close() })
	r.wg.Wait()
}

// corruptPacket deterministically mangles a copy of buf according to style.
// The returned slice may be shorter (truncation) than the original.
func corruptPacket(b []byte, style int) []byte {
	if len(b) == 0 {
		return b
	}
	out := append([]byte(nil), b...)
	switch style {
	case 0: // deep byte flip inside the sealed payload (AEAD-tamper path)
		out[len(out)-1] ^= 0x5A
	case 1: // truncated datagram: header and partial body only
		out = out[:len(out)/2]
	case 2: // emptied datagram (0..3 bytes of junk)
		out = out[:len(out)%4]
	case 3: // flipped transaction id: answer no longer matches any query
		out[0] ^= 0xFF
	case 4: // mutated header flags/rcode (TC, rcode bits)
		idx := 2 + len(out)%2
		out[idx] ^= 0x0F
	}
	return out
}

func (r *corruptRelay) scheduleResp() (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.respSeen++
	if r.corruptNthResp > 0 && r.respSeen%r.corruptNthResp == 0 {
		r.respCorrupt++
		return (r.respCorrupt - 1) % 5, true
	}
	return 0, false
}

func (r *corruptRelay) scheduleQuery() (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.querySeen++
	if r.corruptNthQuery > 0 && r.querySeen%r.corruptNthQuery == 0 {
		r.queryCorrupt++
		return (r.queryCorrupt - 1) % 5, true
	}
	return 0, false
}

func (r *corruptRelay) serve(pc net.PacketConn) {
	defer r.wg.Done()
	serverUDP, err := net.ResolveUDPAddr("udp", r.serverAddr)
	if err != nil {
		return
	}
	var flowMu sync.Mutex
	flows := map[string]*net.UDPConn{}
	defer func() {
		flowMu.Lock()
		for _, up := range flows {
			_ = up.Close()
		}
		flowMu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		payload := buf[:n]
		if !r.disabled.Load() {
			if style, ok := r.scheduleQuery(); ok {
				payload = corruptPacket(payload, style)
			}
		}
		key := clientAddr.String()
		flowMu.Lock()
		up, ok := flows[key]
		if !ok {
			up, err = net.DialUDP("udp", nil, serverUDP)
			if err != nil {
				flowMu.Unlock()
				continue
			}
			flows[key] = up
			r.wg.Add(1)
			go r.upstream(up, clientAddr, pc, &flowMu, flows, key)
		}
		flowMu.Unlock()
		_, _ = up.Write(payload)
	}
}

func (r *corruptRelay) upstream(up *net.UDPConn, clientAddr net.Addr, pc net.PacketConn, flowMu *sync.Mutex, flows map[string]*net.UDPConn, key string) {
	defer r.wg.Done()
	defer func() {
		flowMu.Lock()
		if flows[key] == up {
			delete(flows, key)
		}
		flowMu.Unlock()
		_ = up.Close()
	}()
	buf := make([]byte, 65535)
	for {
		// Flow idle budget: the agent pool churns UDP source ports over a long
		// storm, and each flow here costs one goroutine + one socket until its
		// upstream read errors. A quiet flow is retired after 30s so resource
		// use stays bounded for the long (600s+) BUG-5 measurement runs.
		_ = up.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		payload := buf[:n]
		if !r.disabled.Load() {
			if style, ok := r.scheduleResp(); ok {
				payload = corruptPacket(payload, style)
			}
		}
		_, _ = pc.WriteTo(payload, clientAddr)
	}
}

// recordSink is a TCP sink that keeps every received byte so a test can
// verify the stronger invariant than "sha matched": whatever arrived at the
// target must be an exact prefix of what was sent — data can be missing
// (stalled transfer), but never silently wrong.
type recordSink struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	done chan struct{}
}

// Write makes recordSink an io.Writer directly, so io.Copy(rs, conn) stores
// every delivered byte.
func (rs *recordSink) Write(p []byte) (int, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.buf.Write(p)
}

func (rs *recordSink) serve(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rs.done = make(chan struct{})
	go func() {
		defer close(rs.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(rs, conn)
	}()
	return ln.Addr().String()
}

func (rs *recordSink) snapshot() []byte {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]byte(nil), rs.buf.Bytes()...)
}

// TestLiveFuzzCorruptedResponsesDeliverExactlyOnce: a real transfer through a
// relay that garbles every 3rd DNS response (five deterministic hostile
// shapes, including the AEAD-tamper and the emptied datagram) must still land
// every payload byte at the target exactly once — retries heal loss, but no
// corruption may ever leak through.
func TestLiveFuzzCorruptedResponsesDeliverExactlyOnce(t *testing.T) {
	const secret = "e2e-livefuzz-resp-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	relay := startCorruptRelay(t, fmt.Sprintf("127.0.0.1:%d", s.dnsPort), 3, 0)

	sink := newSlowSink(8<<10, 0)
	sinkAddr := sink.serve(t)

	metricsAddr, agentOut := startDedupAgent(t, s, secret, "-ds", "127.0.0.1", "-dp", relay.port)

	payload := make([]byte, 96<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	op, err := socks5ConnectE2E(s.socksAdr, secret, sinkAddr)
	if err != nil {
		t.Fatalf("SOCKS connect: %v", err)
	}
	defer op.Close()
	uploadThroughSocks(t, op, payload)

	// Budget: 600s ceiling so heavy CPU contention cannot censor the run
	// (BUGS.md BUG-5 stretches the same 96 KB transfer well past 300s and the
	// measured TIME is itself the liveness signal; a tight budget would turn
	// slowness into an integrity-looking failure).
	select {
	case <-sink.done:
	case <-time.After(600 * time.Second):
		m := fetchAgentMetrics(t, metricsAddr)
		respCorrupt, _ := relay.corruptedCounts()
		t.Fatalf("sink never saw EOF: corrupted-response upload did not complete\n"+
			"corrupted responses=%d rounds=%d down=%d transport_fails=%d fatal=%d query_timeouts=%d\nagent output tail:\n%s",
			respCorrupt, m.rounds, m.downTotal, m.transportFails, m.fatalFails, m.queryTimeouts,
			tail(agentOut.String(), 4096))
	}
	got, sum := sink.digest()
	want := sha256.Sum256(payload)
	if got != len(payload) || sum != want {
		t.Fatalf("hostile responses corrupted the stream: got %d bytes sha=%s, want %d bytes sha=%s",
			got, hex.EncodeToString(sum[:8]), len(payload), hex.EncodeToString(want[:8]))
	}

	respCorrupt, _ := relay.corruptedCounts()
	if respCorrupt == 0 {
		t.Fatal("fuzzing was vacuous: no response was ever corrupted")
	}

	m := fetchAgentMetrics(t, metricsAddr)
	t.Logf("live-fuzz shape: corrupted responses=%d rounds=%d down=%d transport_fails=%d fatal=%d query_timeouts=%d hedge_fired=%d",
		respCorrupt, m.rounds, m.downTotal, m.transportFails, m.fatalFails, m.queryTimeouts, m.hedgeFired)
	if m.downTotal != int64(len(payload)) {
		t.Fatalf("axchg_bytes_down_total=%d, want exactly %d delivered bytes", m.downTotal, len(payload))
	}
	if out := agentOut.String(); strings.Contains(out, "panic:") || strings.Contains(out, "fatal error:") {
		t.Fatalf("agent crashed under corrupted responses:\n%s", tail(out, 4096))
	}
}

// TestLiveFuzzEveryResponseGarbageNeverDeliversWrongBytes is the hostile
// worst case: after the agent registers, EVERY DNS response it receives is
// garbage (truncated, emptied, wrong id, mutated flags, or flipped payload).
// Stream-open control rides on those responses, so no stream can ever open —
// the contract is a clean abort: SOCKS greet/auth must still work, the SOCKS
// CONNECT must be refused with a well-formed reply (REP in 1..8, not a wedge
// and not garbage), anything reaching the target must be an exact prefix of
// what was sent, and the agent must never panic.
func TestLiveFuzzEveryResponseGarbageNeverDeliversWrongBytes(t *testing.T) {
	const secret = "e2e-livefuzz-garbage-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	relay := startCorruptRelay(t, fmt.Sprintf("127.0.0.1:%d", s.dnsPort), 1, 0)

	rs := &recordSink{}
	sinkAddr := rs.serve(t)

	metricsAddr, agentOut := startDedupAgent(t, s, secret, "-ds", "127.0.0.1", "-dp", relay.port)

	payload := make([]byte, 8<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	// Over 100% response garbage the CONNECT cannot succeed; the only paths
	// are a well-formed refusal or (incorrectly) a hang/corrupt reply.
	op, err := socks5ConnectE2E(s.socksAdr, secret, sinkAddr)
	if err == nil {
		// Extremely defensive: if a stream somehow opened on this run, the
		// end-to-end invariant still must hold byte-exactly.
		defer op.Close()
		t.Log("stream unexpectedly opened under 100% response garbage")
		_ = op.SetWriteDeadline(time.Now().Add(20 * time.Second))
		_, _ = op.Write(payload)
		_ = op.SetReadDeadline(time.Now().Add(20 * time.Second))
		_, _ = io.Copy(io.Discard, op)
	} else {
		msg := err.Error()
		if !strings.Contains(msg, "socks connect failed: [") {
			t.Fatalf("CONNECT must fail with a structured SOCKS reply, got: %v", err)
		}
		repStr := msg[strings.Index(msg, "[")+1 : strings.Index(msg, "]")]
		var rep []int
		for _, f := range strings.Fields(repStr) {
			var b int
			if _, scanErr := fmt.Sscanf(f, "%d", &b); scanErr != nil {
				t.Fatalf("unparsable SOCKS reply byte %q in %q", f, msg)
			}
			rep = append(rep, b)
		}
		if len(rep) != 10 {
			t.Fatalf("SOCKS5 CONNECT reply must be 10 bytes, got %d (%q)", len(rep), msg)
		}
		if rep[0] != 0x05 || rep[1] < 0x01 || rep[1] > 0x08 {
			t.Fatalf("malformed SOCKS5 reply (VER=%d REP=%d) under response garbage: %q", rep[0], rep[1], msg)
		}
		t.Logf("clean refusal under 100%% response garbage: REP=%d", rep[1])
	}

	select {
	case <-rs.done:
	case <-time.After(5 * time.Second):
	}

	delivered := rs.snapshot()
	if len(delivered) > len(payload) {
		t.Fatalf("target received %d bytes, more than the %d sent", len(delivered), len(payload))
	}
	if !bytes.Equal(delivered, payload[:len(delivered)]) {
		t.Fatalf("SILENT CORRUPTION: %d delivered bytes are not an exact prefix of the payload", len(delivered))
	}
	t.Logf("under 100%% response garbage: delivered %d/%d bytes, prefix-consistent", len(delivered), len(payload))

	if respCorrupt, _ := relay.corruptedCounts(); respCorrupt == 0 {
		t.Fatal("fuzzing was vacuous: no response was ever corrupted")
	}
	// The agent must survive the garbage: its metrics endpoint must still
	// answer and its logs must carry no panic.
	if m := fetchAgentMetrics(t, metricsAddr); m.downTotal < 0 {
		t.Fatal("unreachable: negative counter")
	}
	if out := agentOut.String(); strings.Contains(out, "panic:") || strings.Contains(out, "fatal error:") {
		t.Fatalf("agent crashed under 100%% corrupted responses:\n%s", tail(out, 4096))
	}
}

// TestLiveFuzzCorruptedQueriesStillDeliverExactlyOnce garbles every 2nd query
// heading for the server (the server-side parser fuzz surface). The server
// must reject/drop the garbage without dying, and the agent's retry machinery
// must still deliver the transfer exactly once.
func TestLiveFuzzCorruptedQueriesStillDeliverExactlyOnce(t *testing.T) {
	const secret = "e2e-livefuzz-query-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	relay := startCorruptRelay(t, fmt.Sprintf("127.0.0.1:%d", s.dnsPort), 0, 2)

	sink := newSlowSink(8<<10, 0)
	sinkAddr := sink.serve(t)

	metricsAddr, agentOut := startDedupAgent(t, s, secret, "-ds", "127.0.0.1", "-dp", relay.port)

	payload := make([]byte, 64<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	op, err := socks5ConnectE2E(s.socksAdr, secret, sinkAddr)
	if err != nil {
		t.Fatalf("SOCKS connect: %v", err)
	}
	defer op.Close()
	uploadThroughSocks(t, op, payload)

	// Budget: 600s (see the corrupted-responses scenario: BUGS.md BUG-5 shows
	// contention stretches these transfers far beyond the old tight budgets).
	select {
	case <-sink.done:
	case <-time.After(600 * time.Second):
		t.Fatal("sink never saw EOF: corrupted-query upload did not complete")
	}
	got, sum := sink.digest()
	want := sha256.Sum256(payload)
	if got != len(payload) || sum != want {
		t.Fatalf("hostile queries corrupted the stream: got %d bytes sha=%s, want %d bytes sha=%s",
			got, hex.EncodeToString(sum[:8]), len(payload), hex.EncodeToString(want[:8]))
	}
	_, queryCorrupt := relay.corruptedCounts()
	if queryCorrupt == 0 {
		t.Fatal("fuzzing was vacuous: no query was ever corrupted")
	}
	m := fetchAgentMetrics(t, metricsAddr)
	t.Logf("live-fuzz shape: corrupted queries=%d rounds=%d down=%d transport_fails=%d fatal=%d query_timeouts=%d hedge_fired=%d",
		queryCorrupt, m.rounds, m.downTotal, m.transportFails, m.fatalFails, m.queryTimeouts, m.hedgeFired)
	if m.downTotal != int64(len(payload)) {
		t.Fatalf("axchg_bytes_down_total=%d, want exactly %d delivered bytes", m.downTotal, len(payload))
	}
	if out := agentOut.String(); strings.Contains(out, "panic:") || strings.Contains(out, "fatal error:") {
		t.Fatalf("agent crashed under corrupted queries:\n%s", tail(out, 4096))
	}
}
