package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	stdlog "log"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/dnsserver"

	"github.com/miekg/dns"
)

// TIER F — reverse SOCKS-tunnel end-to-end tests. The LAN host connects to
// the agent's -reverse-listen port; the bytes ride awrite/aread over the DNS
// tunnel; the server dials the target in its own network. These tests pin
// the UPGRADE.md §6 acceptance criteria against the full product path:
//
//	(1) a plain TCP client on the listener reaches the server-side target,
//	(2) a pushed file is SHA-256-exact in BOTH directions,
//	(3) two parallel reverse conns coexist with each other and with SOCKS,
//	(4) the server dying mid-transfer pauses the stream (no client EOF /
//	    no silent truncation-as-success) and its return ends the stream
//	    either by clean completion or by a clean FIN-timeout with every
//	    delivered byte still exact.

// kickoffPseudoRandom fills buf with deterministic incompressible-ish bytes.
// Deterministic seeds keep SHA failures reproducible byte-for-byte.
func kickoffPseudoRandom(buf []byte, seed1, seed2 uint64) {
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[0:], seed1)
	binary.LittleEndian.PutUint64(seed[8:], seed2)
	rand.NewChaCha8(seed).Read(buf)
}

// reverseAgentCfg is the agent side of the fixture: pointed at the test DNS
// server, small poll cadence, no metrics.
func reverseAgentCfg(secret, dnsIP, dnsPort string) config {
	return config{
		domain:        "files.test",
		pass:          secret,
		dnsServer:     dnsIP,
		dnsPort:       dnsPort,
		pollMin:       5 * time.Millisecond,
		pollMax:       50 * time.Millisecond,
		maxConn:       8,
		retries:       3,
		targetTimeout: time.Second,
		protocolMode:  &atomic.Int32{},
	}
}

// startReverseAgent binds the agent-side reverse listeners (and optionally
// the SOCKS poll loop) against a test DNS server, mirroring
// runAgentWithContext: one resolver and one live/maxConn budget shared by
// both directions. Returns the actually-bound listener addresses.
func startReverseAgent(t *testing.T, cfg config, listens, targets string, withPollLoop bool) []string {
	t.Helper()
	forwards, err := parseReverseForwards(listens, targets)
	if err != nil {
		t.Fatal(err)
	}
	r := newTxtResolver(cfg)
	a := &testAgent{cfg: cfg, resolver: r, stop: make(chan struct{})}
	if withPollLoop {
		a.wg.Add(1)
		go a.pollLoop()
	}
	live := new(atomic.Int64)
	stop, addrs, err := startReverseListeners(context.Background(), cfg, r, forwards, cfg.reverseAllow, live, &a.wg)
	if err != nil {
		close(a.stop)
		r.close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		close(a.stop)
		r.close() // in-flight streams see "pool closed" and tear down promptly
		done := make(chan struct{})
		go func() { a.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("agent streams did not stop")
		}
	})
	return addrs
}

// fileSourceServer streams data to every accepted conn and then half-closes
// (FIN) — the file-download endpoint in the server's network. It drains the
// peer until EOF so the bridge's write-half-close path exercises fully.
func fileSourceServer(t *testing.T, data []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	open := make(map[net.Conn]struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(open, c)
					mu.Unlock()
					_ = c.Close()
				}()
				if err := writeAll(c, data); err != nil {
					return // peer is gone (teardown / server kill)
				}
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// fileSinkServer reads each upload until EOF and replies with the hex
// SHA-256 of everything received — the receipt rides the tunnel back, so the
// reply itself proves the download direction after an upload.
func fileSinkServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	open := make(map[net.Conn]struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(open, c)
					mu.Unlock()
					_ = c.Close()
				}()
				sum := sha256.New()
				buf := make([]byte, 32*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						sum.Write(buf[:n])
					}
					if err != nil {
						break
					}
				}
				_, _ = c.Write([]byte(hex.EncodeToString(sum.Sum(nil)) + "\n"))
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// TestReverseListenProxiesToServerSideTarget is the "nc localhost LPORT"
// acceptance run: plain interactive round trips over the reverse port land at
// the server-side target byte-exact, and a write-EOF (nc ^D) half-closes the
// target so its reply drains back and the stream ends with a clean EOF.
func TestReverseListenProxiesToServerSideTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	dnsIP, dnsPort, _, secret := startEmbeddedServer(t)
	target := echoUpstream(t)
	addrs := startReverseAgent(t, reverseAgentCfg(secret, dnsIP, dnsPort), "0", target, false)

	lan, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer lan.Close()
	_ = lan.SetDeadline(time.Now().Add(120 * time.Second))

	for _, msg := range []string{"ping 1\n", "строка с юникодом\n", "\x00\x01\x02binary\n"} {
		if _, err := lan.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(lan, got); err != nil {
			t.Fatalf("echo read %q: %v", msg, err)
		}
		if string(got) != msg {
			t.Fatalf("echo corrupted: got %q want %q", got, msg)
		}
	}

	body := make([]byte, 8192)
	kickoffPseudoRandom(body, 7, 9)
	if err := writeAll(lan, body); err != nil {
		t.Fatal(err)
	}
	// ^D semantics: our FIN must reach the target (E2 eof-marker), the echo
	// must come back complete, and the target's FIN must surface as EOF here.
	if err := lan.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(lan)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("bulk echo corrupted: %d bytes, SHA got %x want %x", len(got), sha256.Sum256(got), sha256.Sum256(body))
	}
	if sum := sha256.Sum256(got); sum != sha256.Sum256(body) {
		t.Fatal("SHA-256 mismatch on the bulk echo")
	}
}

// TestReverseBridgeSHA256ExactBothDirections pushes a file up and pulls a
// file down through the reverse bridge and verifies SHA-256 byte-exactness
// at both ends: the download is hashed on the LAN side, the upload is hashed
// by the server-side sink whose digest reply travels back through the bridge.
func TestReverseBridgeSHA256ExactBothDirections(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	const size = 256 * 1024
	file := make([]byte, size)
	kickoffPseudoRandom(file, 11, 13)
	wantSum := sha256.Sum256(file)

	dnsIP, dnsPort, _, secret := startEmbeddedServer(t)
	cfg := reverseAgentCfg(secret, dnsIP, dnsPort)

	t.Run("download", func(t *testing.T) {
		addrs := startReverseAgent(t, cfg, "0", fileSourceServer(t, file), false)
		lan, err := net.Dial("tcp", addrs[0])
		if err != nil {
			t.Fatal(err)
		}
		defer lan.Close()
		_ = lan.SetDeadline(time.Now().Add(120 * time.Second))

		got, err := io.ReadAll(lan)
		if err != nil {
			t.Fatalf("download broke mid-file (want byte-exact completion): %v", err)
		}
		if len(got) != len(file) {
			t.Fatalf("download truncated: got %d bytes, want %d", len(got), len(file))
		}
		if sum := sha256.Sum256(got); sum != wantSum {
			t.Fatal("download SHA-256 mismatch (silent corruption)")
		}
		if !bytes.Equal(got, file) {
			t.Fatal("download bytes differ despite matching length")
		}
	})

	t.Run("upload", func(t *testing.T) {
		addrs := startReverseAgent(t, cfg, "0", fileSinkServer(t), false)
		lan, err := net.Dial("tcp", addrs[0])
		if err != nil {
			t.Fatal(err)
		}
		defer lan.Close()
		_ = lan.SetDeadline(time.Now().Add(120 * time.Second))

		if err := writeAll(lan, file); err != nil {
			t.Fatalf("upload broke mid-file: %v", err)
		}
		// EOF marks the end of the upload; the sink then replies with the
		// SHA-256 it computed server-side.
		if err := lan.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(lan)
		if err != nil {
			t.Fatalf("digest receipt lost: %v", err)
		}
		if got := strings.TrimSpace(string(reply)); got != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("upload SHA-256 mismatch: server got %s, want %s", got, hex.EncodeToString(wantSum[:]))
		}
	})
}

// TestReverseStreamsCoexistParallelAndWithSOCKS pins the concurrency
// acceptance item: two reverse conns at once must not kill each other, and
// operator SOCKS traffic through the same agent/server must survive both.
func TestReverseStreamsCoexistParallelAndWithSOCKS(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	dnsIP, dnsPort, socksAddr, secret := startEmbeddedServer(t)
	target := echoUpstream(t)
	addrs := startReverseAgent(t, reverseAgentCfg(secret, dnsIP, dnsPort), "0", target, true)

	// Dial everything up front (t.Fatal is only legal on the test goroutine).
	rev1, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer rev1.Close()
	rev2, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer rev2.Close()
	socks := socks5Connect(t, socksAddr, secret, target)
	defer socks.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	run := func(name string, c net.Conn, seed uint64) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.SetDeadline(time.Now().Add(120 * time.Second))
			for round := 0; round < 4; round++ {
				payload := make([]byte, 8*1024)
				kickoffPseudoRandom(payload, seed, uint64(round))
				if err := writeAll(c, payload); err != nil {
					errCh <- fmt.Errorf("%s round %d write: %w", name, round, err)
					return
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(c, got); err != nil {
					errCh <- fmt.Errorf("%s round %d read: %w", name, round, err)
					return
				}
				if sumGot, sumWant := sha256.Sum256(got), sha256.Sum256(payload); sumGot != sumWant {
					errCh <- fmt.Errorf("%s round %d SHA-256 mismatch", name, round)
					return
				}
			}
		}()
	}
	run("reverse-1", rev1, 101)
	run("reverse-2", rev2, 202)
	run("socks", socks, 303)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestReverseStreamSurvivesDNSOutageWithByteExactResume is the reverse-path
// E4 regression: a DNS blackhole wider than the transport patience budget
// must PAUSE the reverse stream — not EOF it — and the transfer must resume
// SHA-exact afterwards. The full product path runs LAN host -> agent ->
// sabotaged forwarder DNS -> server -> file target.
func TestReverseStreamSurvivesDNSOutageWithByteExactResume(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	const size = 128 * 1024
	file := make([]byte, size)
	kickoffPseudoRandom(file, 17, 19)
	wantSum := sha256.Sum256(file)

	dnsIP, dnsPort, _, secret := startTCPEmbeddedServer(t)
	cfg := reverseAgentCfg(secret, dnsIP, dnsPort)
	cfg.tcp = true
	cfg.dnsPathKnown = true
	// One shot per axchg call so the worker retry loop (where E4 lives) sees
	// transport errors at a deterministic cadence inside the blackout, and a
	// forced tiny patience so the budget expires mid-transfer instead of
	// waiting out the production 30-60s windows.
	cfg.retries = 1
	cfg.transportPatienceOverride = 400 * time.Millisecond

	const blackout = 3 * time.Second
	var blackoutAt atomic.Int64
	fwdHost, fwdPort := startSabotageForwarder(t, dnsIP, dnsPort, true, func(name string) bool {
		armed := blackoutAt.Load()
		if armed == 0 || !strings.Contains(name, "axchg") {
			return false
		}
		return time.Since(time.Unix(0, armed)) < blackout
	})
	cfg.dnsServer = fwdHost
	cfg.dnsPort = fwdPort

	logSink := captureAxchgLog(t)
	addrs := startReverseAgent(t, cfg, "0", fileSourceServer(t, file), false)
	lan, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer lan.Close()
	_ = lan.SetDeadline(time.Now().Add(120 * time.Second))

	// Deterministic sync point: the transfer is provably live (the first
	// 8 KiB came through) before the outage is armed.
	head := make([]byte, 8192)
	if _, err := io.ReadFull(lan, head); err != nil {
		t.Fatalf("transfer never went live: %v", err)
	}
	if !bytes.Equal(head, file[:len(head)]) {
		t.Fatal("first chunk corrupted before the outage")
	}
	blackoutAt.Store(time.Now().UnixNano())

	rest, err := io.ReadAll(lan)
	if err != nil {
		t.Fatalf("stream broke across the DNS outage (want pause-not-EOF): %v", err)
	}
	got := append(head, rest...)
	if len(got) != len(file) {
		t.Fatalf("resumed transfer truncated: got %d bytes, want %d", len(got), len(file))
	}
	if sum := sha256.Sum256(got); sum != wantSum {
		t.Fatal("SHA-256 mismatch across the outage (silent corruption)")
	}
	if !bytes.Equal(got, file) {
		t.Fatal("bytes differ across the outage despite matching SHA length")
	}
	// The pause path is the E4 partial reset: the log must show resets and
	// never a fatal axchg teardown ("axchg cid=.. (%d attempts): " line).
	log := logSink.String()
	if !strings.Contains(log, "partial reset after") {
		t.Fatalf("no partial reset reported across a %v blackout: %q", blackout, log)
	}
	if strings.Contains(log, "attempts):") {
		t.Fatalf("fatal axchg close during a recoverable outage: %q", log)
	}
}

// TestReverseStreamTimesOutCleanlyAfterServerKillAndRestart is the hard
// acceptance case: the server dies mid-transfer. The LAN host must observe a
// PAUSE (a blocking read times out — never an EOF/error while data is still
// owed), and when the server returns the stream must end either by clean
// completion or by a clean FIN-timeout. In every branch every delivered byte
// must be an exact prefix of the source file — no silent corruption.
func TestReverseStreamTimesOutCleanlyAfterServerKillAndRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	const size = 256 * 1024
	file := make([]byte, size)
	kickoffPseudoRandom(file, 23, 29)

	dnsIP, dnsPort, secret, kill, restart := startRestartableDNSServer(t)
	addrs := startReverseAgent(t, reverseAgentCfg(secret, dnsIP, dnsPort), "0", fileSourceServer(t, file), false)
	lan, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer lan.Close()

	var received []byte
	buf := make([]byte, 4096)

	// Deterministic mid-session point: 32 KiB of the 256 KiB arrived.
	syncPoint := make([]byte, 32*1024)
	_ = lan.SetReadDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.ReadFull(lan, syncPoint); err != nil {
		t.Fatalf("transfer never went live: %v", err)
	}
	received = append(received, syncPoint...)

	kill()

	// Phase 1 — pause: drain whatever was already in flight, then require a
	// blocking read to TIME OUT. EOF or an error here would mean the stream
	// died with the server instead of pausing (acceptance: no client
	// disconnect while data is still owed).
	paused := false
	for !paused {
		_ = lan.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := lan.Read(buf)
		if n > 0 {
			received = append(received, buf[:n]...)
			continue
		}
		if err == nil {
			continue
		}
		if isTimeout(err) {
			paused = true
			break
		}
		t.Fatalf("LAN conn failed (%v) after server kill — want pause-not-EOF", err)
	}
	if !bytes.Equal(received, file[:len(received)]) {
		t.Fatal("bytes corrupted during the pause (silent corruption)")
	}

	// Phase 2 — server return: the stream must terminate cleanly. Either the
	// remaining bytes arrive and the file completes (finishes branch), or the
	// resumed server reports the tunnel gone and the bridge FINs the LAN
	// side after delivering the exact prefix already read (clean timeout
	// branch). Any corruption fails both branches below.
	restart()
	ended := false
	renewals := 0
	for !ended {
		_ = lan.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := lan.Read(buf)
		if n > 0 {
			received = append(received, buf[:n]...)
		}
		if err == nil {
			continue
		}
		if isTimeout(err) {
			renewals++
			if renewals > 3 {
				t.Fatal("stream hung after server return — want clean finish or clean FIN-timeout")
			}
			continue
		}
		if err != io.EOF {
			t.Fatalf("stream ended uncleanly after server return: %v (want EOF)", err)
		}
		ended = true
	}
	if !bytes.Equal(received, file[:len(received)]) {
		t.Fatal("bytes corrupted after server return (silent corruption)")
	}
	switch {
	case len(received) == len(file):
		t.Log("server return completed the transfer (finishes branch)")
		if sumGot, sumWant := sha256.Sum256(received), sha256.Sum256(file); sumGot != sumWant {
			t.Fatal("completed transfer SHA-256 mismatch")
		}
	default:
		t.Logf("server return ended the stream at %d/%d bytes with an exact prefix (clean timeout branch)", len(received), len(file))
	}
}

// startRestartableDNSServer runs an in-process server whose lifetime the test
// controls: kill() (process death: all server state and its target conns are
// released and queries go unanswered) and restart() (a fresh empty state
// serving again). The UDP socket stays bound for the whole test on purpose —
// rebinding the freed port would race the agent's own ephemeral source ports
// for the same number — so "dead" is modelled query-drop style: a downed host
// and a dropped query look identical to the agent (DNS timeouts), which is
// exactly the E4 pause signal under test.
func startRestartableDNSServer(t *testing.T) (dnsIP, dnsPort, secret string, kill, restart func()) {
	t.Helper()
	secret = "agent-test-secret"
	base := dnsserver.Config{
		Domain:           "files.test",
		Secret:           secret,
		AllowList:        true,
		MaxUploadBytes:   dnsserver.DefaultMaxUploadBytes,
		MaxDownloadBytes: dnsserver.DefaultMaxDownloadBytes,
		AllowProxy:       true,
		ProxyMaxConn:     8,
		ProxyBufBytes:    64 * 1024,
		Logger:           stdlog.New(io.Discard, "", 0),
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr)

	var mu sync.Mutex
	var inner *dnsserver.Server
	serveDNS := func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		srv := inner
		mu.Unlock()
		if srv != nil {
			srv.ServeDNS(w, q)
		}
		// dead: swallow the query exactly like a downed host would
	}
	outer := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(serveDNS)}
	go func() { _ = outer.ActivateAndServe() }()

	start := func() {
		cfg := base
		cfg.DataDir = t.TempDir()
		srv, err := dnsserver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		inner = srv
		mu.Unlock()
	}
	kill = func() {
		mu.Lock()
		srv := inner
		inner = nil
		mu.Unlock()
		if srv != nil {
			srv.Shutdown() // releases tunnels + their target conns, state gone
		}
	}
	restart = func() {
		start()
	}
	start()
	t.Cleanup(func() {
		kill()
		_ = outer.Shutdown()
		_ = pc.Close()
	})
	return "127.0.0.1", strconv.Itoa(addr.Port), secret, kill, restart
}
