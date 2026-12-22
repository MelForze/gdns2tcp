package dnsserver

import (
	"encoding/base32"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// TIER F (reverse SOCKS-tunnel): the agent opens a tunnel toward a target in
// the SERVER's network with the rconnect channel verb and then bridges bytes
// over the ordinary awrite/aread machinery (the exact inverse of the SOCKS
// path). These tests pin the open semantics that keep the byte stream safe:
// one dial per cid even under retransmits, no resurrection after close, and
// the existing exactly-once seq protocol bridging bytes in both directions.

// reverseTargetServer is the stand-in TARGET_HOST:TARGET_PORT the reverse
// tunnel dials on the server side. Every accepted conn is handed to the test
// over conns; accepts counts dials so tests can pin "exactly one dial".
func reverseTargetServer(t *testing.T) (addr string, accepts *atomic.Int64, conns chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acc := new(atomic.Int64)
	conns = make(chan net.Conn, 8)
	var mu sync.Mutex
	open := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			acc.Add(1)
			mu.Lock()
			open[c] = struct{}{}
			mu.Unlock()
			conns <- c
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
		mu.Lock()
		for c := range open {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String(), acc, conns
}

// targetLabels encodes a raw "host:port" string the way the agent's rconnect
// payload does: lowercase base32 chunked at the 63-char label limit.
func targetLabels(t *testing.T, raw string) []string {
	t.Helper()
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(raw)))
	return codec.ChunkString(enc, 63)
}

// rconnectName builds a signed rconnect QNAME. trail carries the optional
// wire marker ("v5").
func rconnectName(t *testing.T, cid, rawTarget string, trail ...string) string {
	t.Helper()
	args := []string{cid}
	args = append(args, targetLabels(t, rawTarget)...)
	args = append(args, trail...)
	return signedName("rconnect", args)
}

// mustRconnect issues one rconnect and returns the reply's wire label (the
// compact slot when granted, else the cid).
func mustRconnect(t *testing.T, s *Server, cid, rawTarget string) string {
	t.Helper()
	resp := s.handleTXT(rconnectName(t, cid, rawTarget, "v5"), "127.0.0.1")
	if len(resp) != 1 || !strings.HasPrefix(resp[0], "OK") {
		t.Fatalf("rconnect %s→%s: %v", cid, rawTarget, resp)
	}
	wireID := cid
	if slot := strings.TrimSpace(strings.TrimPrefix(resp[0], "OK")); slot != "" {
		if !gproxy.ValidWireSlot(slot) {
			t.Fatalf("rconnect granted a malformed slot %q", resp[0])
		}
		wireID = slot
	}
	return wireID
}

func mustRC(t *testing.T, s *Server, wireID string) *reverseConn {
	t.Helper()
	s.reverse.mu.Lock()
	rc := s.reverse.conns[wireID]
	s.reverse.mu.Unlock()
	if rc == nil {
		t.Fatalf("no tunnel registered under %q", wireID)
	}
	return rc
}

// sealUplink encrypts one awrite chunk the way the agent does.
func sealUplink(t *testing.T, rc *reverseConn, seq uint64, plain string) string {
	t.Helper()
	ct := gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, seq, rc.codec.Load().Encode([]byte(plain)))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ct))
}

// recvConn waits for the next accepted target conn (presence check — the
// channel receive is the synchronization point, so this never flakes).
func recvConn(t *testing.T, conns chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-conns:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("target never received the rconnect dial")
		return nil
	}
}

// assertNoMoreDials pins the NEGATIVE half of "exactly one dial": after the
// quiet settle the accept counter must stand at want and no further conn may
// arrive. The settle window only affects this absence check — it can never
// fail a correct run, it just gives the accept goroutine time to surface a
// spurious dial that a buggy implementation would have made.
func assertNoMoreDials(t *testing.T, accepts *atomic.Int64, conns chan net.Conn, want int64) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	if got := accepts.Load(); got != want {
		t.Fatalf("target accepted %d conns, want exactly %d", got, want)
	}
	select {
	case extra := <-conns:
		_ = extra.Close()
		t.Fatalf("target accepted an extra conn (%d total), want exactly %d", accepts.Load(), want)
	default:
	}
}

// TestProxyAgentConnectBridgesBothDirectionsByteExact runs the full open +
// bridge path: agent opens via rconnect, uplink bytes land in the target
// socket byte-exact, target bytes surface via aread byte-exact.
func TestProxyAgentConnectBridgesBothDirectionsByteExact(t *testing.T) {
	s := proxyTestServer(t)
	target, accepts, conns := reverseTargetServer(t)

	cid := "0123456789abcdef"
	wireID := mustRconnect(t, s, cid, target)
	dst := recvConn(t, conns)
	assertNoMoreDials(t, accepts, conns, 1)
	_ = dst.SetDeadline(time.Now().Add(5 * time.Second))

	rc := mustRC(t, s, wireID)
	if rc.target != target {
		t.Fatalf("rc.target=%q, want %q", rc.target, target)
	}

	// Uplink: one awrite chunk must land in the target socket byte-exact.
	up := "hello reverse bridge uplink"
	resp := s.handleTXT(sessionAwriteName(wireID, rc.sessionKey, 1, []string{sealUplink(t, rc, 1, up)}), "127.0.0.1")
	if len(resp) != 1 || resp[0] != "OK" {
		t.Fatalf("awrite reply=%v, want OK", resp)
	}
	buf := make([]byte, len(up))
	if _, err := io.ReadFull(dst, buf); err != nil {
		t.Fatalf("target read: %v", err)
	}
	if string(buf) != up {
		t.Fatalf("uplink corrupted: got %q want %q", buf, up)
	}

	// Downlink: target bytes come back through aread byte-exact.
	down := "reply from target с произвольными байтами \x00\x01"
	if _, err := dst.Write([]byte(down)); err != nil {
		t.Fatal(err)
	}
	found := false
	deadline := time.Now().Add(5 * time.Second)
	for !found && time.Now().Before(deadline) {
		resp := s.handleTXT(sessionAreadName(wireID, rc.sessionKey, 1, false), "127.0.0.1")
		if len(resp) == 0 {
			t.Fatal("empty aread reply")
		}
		switch {
		case resp[0] == "WAIT":
			continue
		case strings.HasPrefix(resp[0], "DATA "):
			payload, err := decodeAreadData(rc, resp, 1)
			if err != nil {
				t.Fatalf("decode aread: %v", err)
			}
			if string(payload) != down {
				t.Fatalf("downlink corrupted: got %q want %q", payload, down)
			}
			found = true
		default:
			t.Fatalf("aread reply=%v, want DATA", resp)
		}
	}
	if !found {
		t.Fatal("target bytes never surfaced through aread")
	}

	// aclose tears the server-side target socket down exactly once.
	resp = s.handleTXT(sessionAcloseName(wireID, rc.sessionKey, 2), "127.0.0.1")
	if len(resp) != 1 || resp[0] != "OK" {
		t.Fatalf("aclose reply=%v, want OK", resp)
	}
	_ = dst.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := dst.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("target socket still open after aclose: n=%d err=%v", n, err)
	}
}

// TestProxyAgentConnectRetransmitDialsExactlyOnce is the open-time
// "bytes exactly once" trap: a retransmitted or duplicated rconnect QNAME
// (DNS retry, hedge partner) must never trigger a second target dial, and
// every duplicate must observe the identical reply.
func TestProxyAgentConnectRetransmitDialsExactlyOnce(t *testing.T) {
	s := proxyTestServer(t)
	target, accepts, conns := reverseTargetServer(t)
	cid := "aaaabbbbccccdddd"
	name := rconnectName(t, cid, target, "v5")

	first := s.handleTXT(name, "127.0.0.1")
	if len(first) != 1 || !strings.HasPrefix(first[0], "OK") {
		t.Fatalf("rconnect=%v, want OK", first)
	}
	legit := recvConn(t, conns)
	defer legit.Close()

	// Sequential retransmit.
	second := s.handleTXT(name, "127.0.0.1")
	if len(second) != 1 || second[0] != first[0] {
		t.Fatalf("retransmit reply=%v, want identical %v (idempotency broken)", second, first)
	}

	// Concurrent duplicates (in-flight request + retry racing the reply).
	const dupes = 8
	replies := make([]string, dupes)
	var wg sync.WaitGroup
	for i := 0; i < dupes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp := s.handleTXT(name, "127.0.0.1")
			if len(resp) == 1 {
				replies[i] = resp[0]
			}
		}(i)
	}
	wg.Wait()
	for i, r := range replies {
		if r != first[0] {
			t.Fatalf("concurrent duplicate %d reply=%q, want %q", i, r, first[0])
		}
	}
	assertNoMoreDials(t, accepts, conns, 1)
}

// TestProxyAgentConnectReplayAfterCloseIsRefused guards against a replayed
// rconnect QNAME (still valid under the 15-min HMAC window) resurrecting a
// finished tunnel: after aclose the same cid must be refused without dialing.
func TestProxyAgentConnectReplayAfterCloseIsRefused(t *testing.T) {
	s := proxyTestServer(t)
	target, accepts, conns := reverseTargetServer(t)
	cid := "1111222233334444"

	wireID := mustRconnect(t, s, cid, target)
	c := recvConn(t, conns)
	_ = c.Close()
	assertNoMoreDials(t, accepts, conns, 1)
	rc := mustRC(t, s, wireID)
	if resp := s.handleTXT(sessionAcloseName(wireID, rc.sessionKey, 1), "127.0.0.1"); len(resp) != 1 || resp[0] != "OK" {
		t.Fatalf("aclose=%v, want OK", resp)
	}

	replay := s.handleTXT(rconnectName(t, cid, target, "v5"), "127.0.0.1")
	if len(replay) != 1 || replay[0] != "ERR closed" {
		t.Fatalf("replayed rconnect after teardown=%v, want [ERR closed]", replay)
	}
	assertNoMoreDials(t, accepts, conns, 1)
}

// TestProxyAgentConnectRejects pins the rejection matrix: everything that is
// not a well-formed, permitted open must fail without touching the target.
func TestProxyAgentConnectRejects(t *testing.T) {
	target, accepts, conns := reverseTargetServer(t)

	t.Run("proxy disabled", func(t *testing.T) {
		s := newTestServer(t)
		resp := s.handleTXT(rconnectName(t, "0123456789abcdef", target), "127.0.0.1")
		if len(resp) != 1 || resp[0] != proxyDisabledResponse {
			t.Fatalf("reply=%v, want %q", resp, proxyDisabledResponse)
		}
	})
	t.Run("bad auth", func(t *testing.T) {
		s := proxyTestServer(t)
		args := append([]string{"0123456789abcdef"}, targetLabels(t, target)...)
		resp := s.handleTXT(protocol.JoinName(testDomain, "rconnect", append(args, "1234", "dG90YWxseWJvZ3Vz")), "127.0.0.1")
		if len(resp) != 1 || resp[0] != authFailedResponse {
			t.Fatalf("reply=%v, want %q", resp, authFailedResponse)
		}
	})
	t.Run("bad cid", func(t *testing.T) {
		s := proxyTestServer(t)
		resp := s.handleTXT(rconnectName(t, "not-a-cid", target), "127.0.0.1")
		if len(resp) != 1 || resp[0] != "ERR malformed" {
			t.Fatalf("reply=%v, want [ERR malformed]", resp)
		}
	})
	t.Run("bad target", func(t *testing.T) {
		s := proxyTestServer(t)
		for _, raw := range []string{"ho st:80", "host", "host:0", "localhost:70000"} {
			resp := s.handleTXT(rconnectName(t, "0123456789abcdef", raw), "127.0.0.1")
			if len(resp) != 1 || !strings.HasPrefix(resp[0], "ERR ") {
				t.Fatalf("target %q reply=%v, want ERR", raw, resp)
			}
		}
	})
	t.Run("target not base32", func(t *testing.T) {
		s := proxyTestServer(t)
		resp := s.handleTXT(rconnectName(t, "0123456789abcdef", "!!!not base32!!!"), "127.0.0.1")
		if len(resp) != 1 || !strings.HasPrefix(resp[0], "ERR ") {
			t.Fatalf("reply=%v, want ERR", resp)
		}
	})
	t.Run("no target labels", func(t *testing.T) {
		s := proxyTestServer(t)
		resp := s.handleTXT(signedName("rconnect", []string{"0123456789abcdef", "v5"}), "127.0.0.1")
		if len(resp) != 1 || !strings.HasPrefix(resp[0], "ERR ") {
			t.Fatalf("reply=%v, want ERR", resp)
		}
	})

	assertNoMoreDials(t, accepts, conns, 0)

	t.Run("cid conflict", func(t *testing.T) {
		s := proxyTestServer(t)
		c2, a2, conns2 := reverseTargetServer(t)
		cid := "2222333344445555"
		mustRconnect(t, s, cid, c2)
		c := recvConn(t, conns2)
		defer c.Close()
		resp := s.handleTXT(rconnectName(t, cid, "127.0.0.1:9"), "127.0.0.1")
		if len(resp) != 1 || resp[0] != "ERR cid" {
			t.Fatalf("cid reuse reply=%v, want [ERR cid]", resp)
		}
		assertNoMoreDials(t, a2, conns2, 1)
	})
	t.Run("capacity", func(t *testing.T) {
		s := newTestServer(t, func(cfg *Config) {
			cfg.AllowProxy = true
			cfg.ProxyMaxConn = 1
			cfg.ProxyBufBytes = 64 * 1024
		})
		c2, a2, conns2 := reverseTargetServer(t)
		mustRconnect(t, s, "3333444455556666", c2)
		c := recvConn(t, conns2)
		defer c.Close()
		resp := s.handleTXT(rconnectName(t, "4444555566667777", c2), "127.0.0.1")
		if len(resp) != 1 || resp[0] != "ERR capacity" {
			t.Fatalf("over-capacity reply=%v, want [ERR capacity]", resp)
		}
		assertNoMoreDials(t, a2, conns2, 1)
	})
	t.Run("allow list", func(t *testing.T) {
		c2, a2, conns2 := reverseTargetServer(t)
		s := newTestServer(t, func(cfg *Config) {
			cfg.AllowProxy = true
			cfg.ProxyMaxConn = 4
			cfg.ReverseAllowTargets = []string{c2}
		})
		resp := s.handleTXT(rconnectName(t, "5555666677778888", target), "127.0.0.1")
		if len(resp) != 1 || resp[0] != "ERR denied" {
			t.Fatalf("off-allowlist target reply=%v, want [ERR denied]", resp)
		}
		mustRconnect(t, s, "5555666677778888", c2)
		c := recvConn(t, conns2)
		defer c.Close()
		assertNoMoreDials(t, a2, conns2, 1)
	})
}

// TestProxyAgentConnectDialFailureStatus pins that a closed target port is
// reported to the agent as a refusal and that a failure consumes the cid:
// the agent aborts the LAN connection instead of waiting for a tunnel that
// will never exist, and a retransmit cannot dial again.
func TestProxyAgentConnectDialFailureStatus(t *testing.T) {
	s := proxyTestServer(t)
	// Bind and immediately close to get a port that refuses connections.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := probe.Addr().String()
	_ = probe.Close()

	resp := s.handleTXT(rconnectName(t, "6666777788889999", dead, "v5"), "127.0.0.1")
	if len(resp) != 1 || resp[0] != "ERR refused" {
		t.Fatalf("dial-refused reply=%v, want [ERR refused]", resp)
	}
	resp2 := s.handleTXT(rconnectName(t, "6666777788889999", dead, "v5"), "127.0.0.1")
	if len(resp2) != 1 || resp2[0] != "ERR closed" {
		t.Fatalf("refused retransmit reply=%v, want [ERR closed]", resp2)
	}
	s.reverse.mu.Lock()
	n := len(s.reverse.conns)
	s.reverse.mu.Unlock()
	if n != 0 {
		t.Fatalf("failed dial left %d live tunnels, want 0", n)
	}
}

// TestProxyAgentConnectSlotSweep keeps the open/close accounting honest for
// reverse tunnels: the slot alias registered at open must go away with the
// tunnel so capacity math never counts ghosts.
func TestProxyAgentConnectSlotSweep(t *testing.T) {
	s := proxyTestServer(t)
	target, _, conns := reverseTargetServer(t)
	cid := "7777888899990000"
	wireID := mustRconnect(t, s, cid, target)
	if wireID == cid {
		t.Skip("no slot granted; nothing to sweep")
	}
	select {
	case c := <-conns:
		defer c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no dial")
	}
	rc := mustRC(t, s, wireID)
	s.handleTXT(sessionAcloseName(wireID, rc.sessionKey, 1), "127.0.0.1")
	s.reverse.mu.Lock()
	aliases := 0
	for _, c := range s.reverse.conns {
		if c == rc {
			aliases++
		}
	}
	s.reverse.mu.Unlock()
	if aliases != 0 {
		t.Fatalf("closed tunnel still reachable under %d keys", aliases)
	}
}
