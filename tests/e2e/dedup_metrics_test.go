// Package e2e: O3 downlink re-pull deduplication coverage at the binary
// level. The live O1 upload-heavy A/B (2026-12-01) measured
// axchg_bytes_down_total carrying 1.2-2.4x the useful bytes while the target
// stream stayed SHA-exact — duplicate re-pulls of chunks the agent already
// had, paid for in wasted DNS rounds and inflated counters. These tests pin
// the two user-visible invariants:
//
//  1. the agent's down counter matches the bytes actually delivered to the
//     target (exactly, no duplicate accounting);
//  2. loss and outage recovery still stream every byte exactly once.
//
// The upload-heavy shape is reproduced faithfully: the operator pushes a
// bulk payload through SOCKS (it travels in aread response payloads) into a
// deliberately slow sink, so read ACKs lag behind deliveries — exactly the
// window in which the server used to re-pull already-delivered chunks.
package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowSink is an in-process upload target: it consumes the operator's
// payload at a deliberate pace (widening the read-ACK lag window) and
// records exactly what reached the target.
type slowSink struct {
	mu      sync.Mutex
	count   int
	sha     hash.Hash
	perWait time.Duration
	chunk   int
	done    chan struct{}
	once    sync.Once
}

func newSlowSink(chunk int, perWait time.Duration) *slowSink {
	s := &slowSink{chunk: chunk, perWait: perWait, done: make(chan struct{})}
	s.sha = sha256.New()
	return s
}

func (s *slowSink) serve(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	return ln.Addr().String()
}

func (s *slowSink) handle(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, s.chunk)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			s.mu.Lock()
			s.count += n
			s.sha.Write(buf[:n])
			s.mu.Unlock()
			if s.perWait > 0 {
				time.Sleep(s.perWait)
			}
		}
		if err != nil {
			s.once.Do(func() { close(s.done) })
			return
		}
	}
}

// digest returns the number of bytes delivered to the sink and their SHA-256.
func (s *slowSink) digest() (int, [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sum [32]byte
	copy(sum[:], s.sha.Sum(nil))
	return s.count, sum
}

// agentMetrics is a parsed subset of the agent's Prometheus surface. Every
// field is optional: unknown counters parse as absent (nil) so this harness
// also runs against binaries that predate them.
type agentMetrics struct {
	downTotal      int64
	downWire       *int64
	dupChunks      *int64
	rounds         int64
	transportFails int64
	fatalFails     int64
	queryTimeouts  int64
	hedgeFired     int64
}

func fetchAgentMetrics(t *testing.T, addr string) agentMetrics {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatalf("agent metrics fetch: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("agent metrics read: %v", err)
	}
	var m agentMetrics
	for _, line := range strings.Split(string(body), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok || !strings.HasPrefix(name, "gdns2tcp_agent_") {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			continue
		}
		switch name {
		case "gdns2tcp_agent_axchg_bytes_down_total":
			m.downTotal = v
		case "gdns2tcp_agent_axchg_bytes_down_wire_total":
			m.downWire = &v
		case "gdns2tcp_agent_axchg_down_dup_chunks_total":
			m.dupChunks = &v
		case "gdns2tcp_agent_axchg_rounds_total":
			m.rounds = v
		case "gdns2tcp_agent_axchg_transport_fails_total":
			m.transportFails = v
		case "gdns2tcp_agent_axchg_fatal_fails_total":
			m.fatalFails = v
		case "gdns2tcp_agent_query_timeouts_total":
			m.queryTimeouts = v
		case "gdns2tcp_agent_hedge_fired_total":
			m.hedgeFired = v
		}
	}
	return m
}

// syncBuffer is a bytes.Buffer that can be written by exec.Cmd plumbing
// (Stdout/Stderr copies run on their own goroutine) while the test reads
// log tails on failure. An optional tee sink hard-links the same bytes to
// an out-of-band store (e.g. a file) so they survive even when the whole
// test process dies to a global timeout panic before a failure handler can
// print the buffer (the BUG-5 wedge cases reliably hit exactly that).
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	tee io.Writer // optional; written in Write() alongside buf, non-fatal on error
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if b.tee != nil {
		_, _ = b.tee.Write(p) // best-effort mirror; buf is the source of truth
	}
	return n, err
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newSyncBufferWithTee builds a syncBuffer mirroring everything it captures
// to the file named by the GDNS2TCP_TEST_AGENTLOG env var, if set. Tests that
// do not set the env behave exactly as before (single in-memory buffer).
func newSyncBufferWithTee() *syncBuffer {
	out := &syncBuffer{}
	path := os.Getenv("GDNS2TCP_TEST_AGENTLOG")
	if path == "" {
		return out
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return out // non-fatal: fall back to in-memory capture only
	}
	out.tee = f
	return out
}

// startDedupAgent runs the real agent binary against the server, exposing
// its metrics on a local port, and waits until the endpoint answers.
func startDedupAgent(t *testing.T, s *e2eServer, secret string, extraArgs ...string) (metricsAddr string, stderr *syncBuffer) {
	t.Helper()
	out := newSyncBufferWithTee()
	for attempt := 0; attempt < 5; attempt++ {
		port := freeTCPPort(t)
		args := []string{
			"-d", "files.example.com", "-p", secret,
			"-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort),
			"-poll-min", "20ms", "-poll-max", "100ms",
			"-max-conn", "4", "-retries", "5",
			"-metrics-addr", fmt.Sprintf("127.0.0.1:%d", port),
		}
		args = append(args, extraArgs...)
		agent := exec.Command(bin(t, "gdns2tcp-client-proxy"), args...)
		agent.Stderr = out
		agent.Stdout = out
		if err := agent.Start(); err != nil {
			t.Fatalf("start agent: %v", err)
		}
		t.Cleanup(func() {
			_ = agent.Process.Kill()
			_, _ = agent.Process.Wait()
		})
		metricsAddr = fmt.Sprintf("127.0.0.1:%d", port)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if resp, err := http.Get("http://" + metricsAddr + "/metrics"); err == nil {
				resp.Body.Close()
				return metricsAddr, out
			}
			if agent.ProcessState != nil {
				break // instant bind failure — try a fresh port
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	}
	t.Fatalf("agent metrics endpoint never answered; agent output:\n%s", out.String())
	return "", nil
}

// uploadThroughSocks pushes payload into conn (the SOCKS stream to the
// sink), half-closes the write side and waits for the tunnel to finish.
func uploadThroughSocks(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		writeErr <- err
	}()
	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	_, _ = io.Copy(io.Discard, conn) // drain to EOF: the tunnel close is the sync point
	if err := <-writeErr; err != nil {
		t.Fatalf("operator write: %v", err)
	}
}

// TestO3UploadDownCounterMatchesDeliveredBytes is the binary-level trap for
// the O3 anomaly (scenario a/b): on a healthy channel the agent's
// axchg_bytes_down_total must equal exactly the payload delivered to the
// target — not 1.2-2.4x of it. The sink reads slowly so read ACKs lag and
// the server's old re-pull behaviour would show up as counter inflation.
func TestO3UploadDownCounterMatchesDeliveredBytes(t *testing.T) {
	const secret = "e2e-o3-dedup-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	// 128 KB upload in 8 KB reads at 10 ms — the sink is the bottleneck, so
	// delivered chunks sit un-acked on the server for the whole transfer.
	sink := newSlowSink(8<<10, 10*time.Millisecond)
	sinkAddr := sink.serve(t)

	metricsAddr, agentOut := startDedupAgent(t, s, secret)

	payload := make([]byte, 128<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	op, err := socks5ConnectE2E(s.socksAdr, secret, sinkAddr)
	if err != nil {
		t.Fatalf("SOCKS connect: %v", err)
	}
	defer op.Close()
	uploadThroughSocks(t, op, payload)

	select {
	case <-sink.done:
	case <-time.After(60 * time.Second):
		t.Fatal("sink never saw EOF: upload did not complete")
	}
	got, sum := sink.digest()
	want := sha256.Sum256(payload)
	if got != len(payload) || sum != want {
		t.Fatalf("target delivery mismatch: got %d bytes sha=%s, want %d bytes sha=%s",
			got, hex.EncodeToString(sum[:8]), len(payload), hex.EncodeToString(want[:8]))
	}

	m := fetchAgentMetrics(t, metricsAddr)
	if m.downTotal != int64(len(payload)) {
		t.Fatalf("axchg_bytes_down_total=%d, want exactly %d delivered bytes (duplicate re-pull accounting, O3)",
			m.downTotal, len(payload))
	}
	if m.downWire != nil {
		dupBytes := *m.downWire - m.downTotal
		t.Logf("down wire=%d delivered=%d duplicate-bytes=%d rounds=%d", *m.downWire, m.downTotal, dupBytes, m.rounds)
		if dupBytes > int64(len(payload)/8)+1 {
			t.Fatalf("healthy channel carried %d duplicate downlink bytes (want ≲ %d): re-pulls not suppressed", dupBytes, len(payload)/8)
		}
	}
	if m.dupChunks != nil {
		t.Logf("duplicate chunk arrivals at agent: %d", *m.dupChunks)
	}
	t.Logf("agent output tail:\n%s", tail(agentOut.String(), 2048))
}

// TestO3LossyRateDeliveredExactlyOnce (scenario v): deterministic response
// loss on the DNS path must still deliver every byte to the target exactly
// once — retries and retransmits are the recovery mechanism here, and the
// O3 deduplication must not have made them lossy.
func TestO3LossyRateDeliveredExactlyOnce(t *testing.T) {
	const secret = "e2e-o3-lossy-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	relay := startLossyRelay(t, fmt.Sprintf("127.0.0.1:%d", s.dnsPort), 5) // drop every 5th response

	sink := newSlowSink(32<<10, 0)
	sinkAddr := sink.serve(t)

	metricsAddr, _ := startDedupAgent(t, s, secret, "-ds", "127.0.0.1", "-dp", fmt.Sprint(relay.port))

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

	select {
	case <-sink.done:
	case <-time.After(120 * time.Second):
		t.Fatal("sink never saw EOF: lossy upload did not complete")
	}
	got, sum := sink.digest()
	want := sha256.Sum256(payload)
	if got != len(payload) || sum != want {
		t.Fatalf("lossy transfer corrupted the stream: got %d bytes sha=%s, want %d bytes sha=%s",
			got, hex.EncodeToString(sum[:8]), len(payload), hex.EncodeToString(want[:8]))
	}
	m := fetchAgentMetrics(t, metricsAddr)
	if m.downTotal != int64(len(payload)) {
		t.Fatalf("lossy transfer: axchg_bytes_down_total=%d, want %d delivered bytes", m.downTotal, len(payload))
	}
}

// TestO3BlackholePauseThenRepeatStaysByteExact (scenario г): an outage in
// the middle of a transfer — queries and answers stop flowing for a while,
// then resume. Everything the resuming pipeline repeats (retried nonces and
// re-sent retained chunks) must land at the target exactly once.
func TestO3BlackholePauseThenRepeatStaysByteExact(t *testing.T) {
	const secret = "e2e-o3-pause-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	relay := startLossyRelay(t, fmt.Sprintf("127.0.0.1:%d", s.dnsPort), 0) // no drops — pause only

	sink := newSlowSink(16<<10, 0)
	sinkAddr := sink.serve(t)

	metricsAddr, _ := startDedupAgent(t, s, secret, "-ds", "127.0.0.1", "-dp", fmt.Sprint(relay.port))

	payload := make([]byte, 96<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	op, err := socks5ConnectE2E(s.socksAdr, secret, sinkAddr)
	if err != nil {
		t.Fatalf("SOCKS connect: %v", err)
	}
	defer op.Close()

	writeErr := make(chan error, 1)
	go func() {
		_, err := op.Write(payload)
		if tc, ok := op.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		writeErr <- err
	}()

	// Phase of uninterrupted tunnel, then a hard transport pause, then let
	// the pipeline resume and repeat whatever it must.
	time.Sleep(500 * time.Millisecond)
	relay.setPaused(true)
	time.Sleep(3 * time.Second)
	relay.setPaused(false)

	_ = op.SetReadDeadline(time.Now().Add(120 * time.Second))
	_, _ = io.Copy(io.Discard, op)
	if err := <-writeErr; err != nil {
		t.Fatalf("operator write: %v", err)
	}
	select {
	case <-sink.done:
	case <-time.After(120 * time.Second):
		t.Fatal("sink never saw EOF after the pause: transfer did not resume")
	}
	got, sum := sink.digest()
	want := sha256.Sum256(payload)
	if got != len(payload) || sum != want {
		t.Fatalf("pause+repeats corrupted the stream: got %d bytes sha=%s, want %d bytes sha=%s",
			got, hex.EncodeToString(sum[:8]), len(payload), hex.EncodeToString(want[:8]))
	}
	m := fetchAgentMetrics(t, metricsAddr)
	if m.downTotal != int64(len(payload)) {
		t.Fatalf("after pause: axchg_bytes_down_total=%d, want %d delivered bytes", m.downTotal, len(payload))
	}
}

// tail returns the last n bytes of s, for log context in failures.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
