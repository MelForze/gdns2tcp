package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// The axchg worker must tear a stream down immediately only for errors that
// cannot heal — server-reported terminal states ("ERR write", "ERR closed",
// "ERR auth", ...) and dead pools — while transport-class failures (DNS
// timeouts, SERVFAIL/REFUSED, jumbled answers, socket losses) AND the
// server's "ERR seq" window refusal ride out stumbles inside a patience
// budget. "ERR seq" is backpressure, never teardown: killing the worker there
// dropped the job's un-sent tail (permanent hole in the byte stream) and
// cascaded stopAll() across peer workers (agent-wide truncation under loss).
func TestIsFatalAxchgErrorClassification(t *testing.T) {
	stubIP, stubPort := startProxyTXTStub(t, func(string) (string, bool) { return "ERR write", true })
	cfg := config{
		domain:         "files.test",
		pass:           "secret",
		dnsServer:      stubIP,
		dnsPort:        stubPort,
		retries:        1,
		queryScheduler: newFairQueryScheduler(2),
	}
	r := newTxtResolver(cfg)
	defer r.close()
	r.timeout = 500 * time.Millisecond

	// The real wrap path: a server "ERR <x>" head must surface with its text
	// intact and classify fatal — existing log matchers rely on the text.
	_, err := agentExchange(cfg, r, testAxchgSession(t, cfg, "0123456789abcdef"), "0123456789abcdef", 0, nil, protocol.AuthDomain(cfg.domain), nil)
	if err == nil {
		t.Fatal("expected ERR write failure")
	}
	if err.Error() != "ERR write" {
		t.Fatalf("error text changed: %q", err)
	}
	if !isFatalAxchgError(err) {
		t.Fatal(`"ERR <x>" server head must be fatal`)
	}

	// Resolver/pool shutdown is permanent too: after close() every round
	// fails with "pool closed" and must tear the stream down, not spin
	// through the transport patience window.
	r.close()
	_, err = agentExchange(cfg, r, testAxchgSession(t, cfg, "0123456789abcdef"), "0123456789abcdef", 0, nil, protocol.AuthDomain(cfg.domain), nil)
	if err == nil || !strings.Contains(err.Error(), "pool closed") {
		t.Fatalf("want pool closed error, got %v", err)
	}
	if !isFatalAxchgError(err) {
		t.Fatalf("pool shutdown must be fatal, got %v", err)
	}

	fatal := []error{
		&fatalAxchgError{msg: "ERR closed"},
		&fatalAxchgError{msg: "ERR auth bad password"},
		&fatalAxchgError{msg: "ERR malformed"},
		&fatalAxchgError{msg: "ERR seq"},
	}
	for _, err := range fatal {
		if !isFatalAxchgError(err) {
			t.Fatalf("%v must be fatal", err)
		}
	}

	nonFatal := []error{
		// "ERR seq" and its resync-hint refinement are backpressure: the
		// worker holds the job and retries (resyncing its cursor to the
		// server's confirmed sequence when the hint is present).
		errServerSeq,
		&seqResyncError{applied: 0x2a},
		errors.New("udp exchange timeout"),
		errors.New("tcp exchange timeout"),
		fmt.Errorf("DNS response code %s", "SERVFAIL"),
		fmt.Errorf("DNS response code %s", "REFUSED"),
		errors.New("DNS ID mismatch"),
		errors.New("DNS question mismatch: response for \"x\", want \"y\""),
		errors.New("DNS message is not a response"),
		errors.New("tcp pool conn closed during exchange"),
		errors.New("tcp pool closed"),
		errDNSResponseTruncated,
		errors.New("decrypt axchg payload: cipher: message authentication failed"),
		errors.New("malformed PART response"),
	}
	for _, err := range nonFatal {
		if isFatalAxchgError(err) {
			t.Fatalf("%v must be transport-class", err)
		}
	}
}

// TestAgentExchangeErrSeqResyncHint pins the "ERR seq" resync contract: the
// server answers the window refusal as ["ERR seq", "SYNC <appliedHex>"] and
// the agent surfaces it as *seqResyncError carrying the confirmed sequence —
// errors.Is(err, errServerSeq) keeps holding for every existing matcher.
func TestAgentExchangeErrSeqResyncHint(t *testing.T) {
	// Stub with TWO TXT character-strings ("ERR seq" + the "SYNC <hex>"
	// hint) — the server packs one segment per character-string.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		if len(request.Question) == 0 {
			return
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		response.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: []string{"ERR seq", "SYNC 2a"},
		}}
		_ = w.WriteMsg(response)
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-done
	})
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	cfg := config{
		domain:         "files.test",
		pass:           "secret",
		dnsServer:      "127.0.0.1",
		dnsPort:        strconv.Itoa(udpAddr.Port),
		retries:        1,
		queryScheduler: newFairQueryScheduler(2),
	}
	r := newTxtResolver(cfg)
	defer r.close()
	r.timeout = 500 * time.Millisecond

	ts := testAxchgSession(t, cfg, "0123456789abcdef")
	job := &awriteJob{seqs: []uint64{0x30}, data: [][]byte{[]byte("payload")}}
	_, err = agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil)
	if err == nil || !errors.Is(err, errServerSeq) {
		t.Fatalf("want errServerSeq class, got %v", err)
	}
	var sre *seqResyncError
	if !errors.As(err, &sre) {
		t.Fatalf("want *seqResyncError carrying the SYNC hint, got %T %v", err, err)
	}
	if sre.applied != 0x2a {
		t.Fatalf("resync applied=%x, want 2a", sre.applied)
	}
	if isFatalAxchgError(err) {
		t.Fatal("ERR seq must never classify fatal")
	}
}

func testAxchgSession(t *testing.T, cfg config, cid string) *tunnelSession {
	t.Helper()
	aead, err := gproxy.SessionAEAD(cfg.pass, cid)
	if err != nil {
		t.Fatal(err)
	}
	compressor, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	return &tunnelSession{aead: aead, sessionKey: protocol.DeriveSessionKey(cfg.pass, cid), compressor: compressor}
}

// runAxchgLoopScenario drives runBidirectionalTunnel against a stub DNS that
// drops every query for `outage` and then answers plain empty reads. It
// reports how long the stream survived and how many rounds recovered.
func runAxchgLoopScenario(t *testing.T, outage, patience time.Duration) (stoppedAfter time.Duration, recovered int, torn bool) {
	t.Helper()
	outageEnd := time.Now().Add(outage)
	var answered atomic.Int32
	ip, port := startProxyTXTStub(t, func(string) (string, bool) {
		if time.Now().Before(outageEnd) {
			return "", false // swallowed like a stalled forwarding resolver
		}
		answered.Add(1)
		return "ACK 0", true
	})
	cfg := config{
		domain:         "files.test",
		pass:           "secret",
		dnsServer:      ip,
		dnsPort:        port,
		retries:        1,
		pollMin:        time.Millisecond,
		pollMax:        5 * time.Millisecond,
		targetTimeout:  time.Second,
		protocolMode:   &atomic.Int32{},
		queryScheduler: newFairQueryScheduler(4),
	}
	r := newTxtResolver(cfg)
	defer r.close()
	r.timeout = 120 * time.Millisecond
	ts := testAxchgSession(t, cfg, "0123456789abcdef")
	upstream, peer := net.Pipe()
	defer func() { upstream.Close(); peer.Close() }()
	tuning := tunnelTuning{
		workers:           4,
		reorderCap:        16,
		backpressureCap:   time.Second,
		transportPatience: patience,
	}
	done := make(chan struct{})
	stoppedCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stoppedCh) }) }
	returned := make(chan struct{})
	begin := time.Now()
	go func() {
		defer close(returned)
		runBidirectionalTunnel(cfg, tuning, r, ts, "0123456789abcdef", upstream, done, stop)
	}()

	select {
	case <-stoppedCh:
		stoppedAfter = time.Since(begin)
		torn = true
	case <-time.After(outage + 3*time.Second):
	}
	close(done)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("runBidirectionalTunnel did not return after done")
	}
	// completed: the tunnel kept (or regained) health and answered rounds.
	return stoppedAfter, int(answered.Load()), torn
}

// A forwarding resolver that stalls must not tear the stream down: while the
// worker's transport patience holds it just retries, and once the patience
// budget is spent (E4) the worker partially resets the tunnel session and
// keeps retrying — the operator sees a pause, not an EOF. Resets are rate-
// limited by the patience budget and reported on the agent log; the stream
// itself is now only torn down by fatal classes (see
// TestIsFatalAxchgErrorClassification and the "ERR write" case below).
func TestAxchgLoopRidesOutDNSOutageAcrossPatienceExpiry(t *testing.T) {
	t.Run("outage inside patience survives", func(t *testing.T) {
		logSink := captureAxchgLog(t)
		stopped, recovered, torn := runAxchgLoopScenario(t, 1200*time.Millisecond, 30*time.Second)
		if torn {
			t.Fatalf("stream torn down after %.3fs despite patience", stopped.Seconds())
		}
		if recovered < 3 {
			t.Fatalf("only %d rounds recovered after the outage", recovered)
		}
		if strings.Contains(logSink.String(), "partial reset") {
			t.Fatalf("partial reset fired inside the patience budget: %q", logSink.String())
		}
	})
	t.Run("outage beyond patience partially resets and survives", func(t *testing.T) {
		logSink := captureAxchgLog(t)
		stopped, recovered, torn := runAxchgLoopScenario(t, 2*time.Second, 300*time.Millisecond)
		if torn {
			t.Fatalf("stream torn down after %.3fs: patience expiry must pause, not kill", stopped.Seconds())
		}
		if recovered < 3 {
			t.Fatalf("only %d rounds recovered after the outage", recovered)
		}
		log := logSink.String()
		if !strings.Contains(log, "partial reset after") {
			t.Fatalf("patience expiry produced no partial reset report: %q", log)
		}
		if !strings.Contains(log, "(epoch") {
			t.Fatalf("partial reset report lacks the session epoch: %q", log)
		}
	})
}

// TestSOCKSStreamSurvivesForwarderDNSOutage drives the full product path —
// operator SOCKS -> server -> agent behind a sabotaged forwarding DNS ->
// echo target. The forwarder swallows (or mangles) axchg queries like a
// forwarding resolver that "cannot keep up"; the byte stream must still
// complete exactly, and a server-reported "ERR write" (terminal: the server
// already closed the operator socket) must still close the stream promptly.
func TestSOCKSStreamSurvivesForwarderDNSOutage(t *testing.T) {
	type mode struct {
		name        string
		tcp         bool
		sabotage    string // "blackout" or "errwrite"
		wantSurvive bool
	}
	for _, tc := range []mode{
		{name: "udp blackout survives", sabotage: "blackout", wantSurvive: true},
		{name: "tcp blackout survives", tcp: true, sabotage: "blackout", wantSurvive: true},
		{name: "tcp ERR write closes stream", tcp: true, sabotage: "errwrite", wantSurvive: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ip, port, socks, secret string
			if tc.tcp {
				ip, port, socks, secret = startTCPEmbeddedServer(t)
			} else {
				ip, port, socks, secret = startEmbeddedServer(t)
			}
			target := echoUpstream(t)

			var blackoutAt atomic.Int64 // unix nano of the first sabotaged axchg
			const blackout = 2 * time.Second
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				name := ""
				if len(q.Question) > 0 {
					name = strings.ToLower(q.Question[0].Name)
				}
				if strings.Contains(name, "axchg") {
					if tc.sabotage == "errwrite" {
						resp := new(dns.Msg)
						resp.SetReply(q)
						resp.Answer = []dns.RR{&dns.TXT{
							Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
							Txt: []string{"ERR write"},
						}}
						_ = w.WriteMsg(resp)
						return
					}
					seen := blackoutAt.Load()
					if seen == 0 {
						blackoutAt.CompareAndSwap(0, time.Now().UnixNano())
						seen = blackoutAt.Load()
					}
					if time.Since(time.Unix(0, seen)) < blackout {
						return // swallowed: the agent sees a query deadline
					}
				}
				netw := "udp"
				if tc.tcp {
					netw = "tcp"
				}
				client := dns.Client{Net: netw, Timeout: 2 * time.Second, UDPSize: 8192}
				resp, _, err := client.Exchange(q, net.JoinHostPort(ip, port))
				if err == nil {
					_ = w.WriteMsg(resp)
				}
			})

			var fwdAddr string
			if tc.tcp {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				forward := &dns.Server{Listener: ln, Net: "tcp", Handler: handler}
				go func() { _ = forward.ActivateAndServe() }()
				t.Cleanup(func() { _ = forward.Shutdown() })
				fwdAddr = ln.Addr().String()
			} else {
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				forward := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: handler}
				go func() { _ = forward.ActivateAndServe() }()
				t.Cleanup(func() { _ = forward.Shutdown() })
				fwdAddr = pc.LocalAddr().String()
			}
			fwdHost, fwdPort, err := net.SplitHostPort(fwdAddr)
			if err != nil {
				t.Fatal(err)
			}

			cfg := config{
				domain:         "files.test",
				pass:           secret,
				dnsServer:      fwdHost,
				dnsPort:        fwdPort,
				tcp:            tc.tcp,
				udpOnly:        !tc.tcp,
				retries:        2,
				pollMin:        time.Millisecond,
				pollMax:        10 * time.Millisecond,
				targetTimeout:  time.Second,
				protocolMode:   &atomic.Int32{},
				queryScheduler: newFairQueryScheduler(8),
				dnsPathKnown:   true,
			}
			r := newTxtResolver(cfg)
			t.Cleanup(r.close)
			// Short per-attempt deadline: a swallowed axchg query must fail
			// fast so the pre-tolerance behaviour (stream torn down at the
			// first failed round, well inside the 2s blackout) is
			// distinguishable from survival.
			r.timeout = 200 * time.Millisecond
			agent := &testAgent{cfg: cfg, resolver: r, stop: make(chan struct{})}
			agent.wg.Add(1)
			go agent.pollLoop()
			t.Cleanup(func() { agent.stopAndWait(t) })

			op := socks5Connect(t, socks, secret, target)
			defer op.Close()
			op.SetDeadline(time.Now().Add(30 * time.Second))
			payload := make([]byte, 32000)
			for i := range payload {
				payload[i] = byte(i)
			}
			writeDone := make(chan error, 1)
			go func() { _, err := op.Write(payload); writeDone <- err }()
			got := make([]byte, len(payload))
			_, err = io.ReadFull(op, got)

			if tc.wantSurvive {
				if err != nil {
					t.Fatalf("stream did not survive the DNS outage: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatal("SOCKS stream changed bytes")
				}
				if werr := <-writeDone; werr != nil {
					t.Fatal(werr)
				}
			} else if err == nil {
				t.Fatal("stream stayed open after server-reported ERR write")
			}
		})
	}
}

// syncLog is a goroutine-safe capture sink for axchgLogf.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureAxchgLog redirects the worker status log (what the agent prints to
// stderr in production) into a capture sink for the rest of the test. The
// sink is mutex-guarded and the redirect is restored on cleanup, so worker
// goroutines may keep logging across the swap without racing.
func captureAxchgLog(t *testing.T) *syncLog {
	t.Helper()
	sink := &syncLog{}
	restore := setAxchgLogWriter(sink)
	t.Cleanup(restore)
	return sink
}

// TestPartialResetSessionEpochIsForwardOnly pins the E4 session-reset
// contract: a partial reset opens a fresh nonce era without ever renumbering
// the request series — nonces strictly increase across epoch boundaries (the
// server's replay window rejects regressions and its response cache is keyed
// by request nonce), and the write/read sequence numbers stay where the
// server's monotone per-cid series put them.
func TestPartialResetSessionEpochIsForwardOnly(t *testing.T) {
	cfg := config{domain: "files.test", pass: "secret"}
	ts := testAxchgSession(t, cfg, "0123456789abcdef")
	pre := ts.nextNonce()
	pre2 := ts.nextNonce()
	if ep := ts.startNewEpoch(); ep != 1 {
		t.Fatalf("first epoch = %d, want 1", ep)
	}
	mid := ts.nextNonce()
	if ep := ts.startNewEpoch(); ep != 2 {
		t.Fatalf("second epoch = %d, want 2", ep)
	}
	post := ts.nextNonce()
	if !(pre < pre2 && pre2 < mid && mid < post) {
		t.Fatalf("nonce series regressed across epoch restarts: %d %d %d %d", pre, pre2, mid, post)
	}
}

// startSabotageForwarder fronts a real embedded server with a forwarding DNS
// that swallows queries while swallow(qname) says so — the fake "forwarding
// resolver that cannot keep up" E4 has to ride out. Returns the forwarder's
// (ip, port).
func startSabotageForwarder(t *testing.T, realIP, realPort string, tcp bool, swallow func(name string) bool) (string, string) {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		name := ""
		if len(q.Question) > 0 {
			name = strings.ToLower(q.Question[0].Name)
		}
		if swallow(name) {
			return // swallowed: the agent sees a query deadline
		}
		netw := "udp"
		if tcp {
			netw = "tcp"
		}
		client := dns.Client{Net: netw, Timeout: 2 * time.Second, UDPSize: 8192}
		resp, _, err := client.Exchange(q, net.JoinHostPort(realIP, realPort))
		if err == nil {
			_ = w.WriteMsg(resp)
		}
	})
	if tcp {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		forward := &dns.Server{Listener: ln, Net: "tcp", Handler: handler}
		go func() { _ = forward.ActivateAndServe() }()
		t.Cleanup(func() { _ = forward.Shutdown() })
		host, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return host, port
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	forward := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = forward.ActivateAndServe() }()
	t.Cleanup(func() { _ = forward.Shutdown() })
	host, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// TestPartialResetKeepsSOCKSByteExactAcrossPatienceExpiry is the E4
// regression: a DNS blackhole longer than the transport patience budget must
// pause the stream — not kill it. The full product path runs operator SOCKS
// -> server -> agent behind a sabotaged forwarding DNS -> echo target with a
// forced tiny patience (transportPatienceOverride), so the budget expires
// mid-download/mid-echo with the transfer still in flight. Asserted:
//
//	(1) the operator's connection is never closed with EOF mid-transfer —
//	    ReadFull completes before any close (an EOF would surface as
//	    io.ErrUnexpectedEOF) and the conn still echoes afterwards;
//	(2) the received byte stream equals the sent bytes exactly
//	    (bytes.Equal + SHA-256);
//	(3) the agent log shows partial resets — never a fatal axchg close.
//
// Fatal classes keep their old behaviour and are pinned by the "ERR write"
// case in TestSOCKSStreamSurvivesForwarderDNSOutage.
func TestPartialResetKeepsSOCKSByteExactAcrossPatienceExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		tcp  bool
	}{
		{name: "udp"},
		{name: "tcp", tcp: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ip, port, socks, secret string
			if tc.tcp {
				ip, port, socks, secret = startTCPEmbeddedServer(t)
			} else {
				ip, port, socks, secret = startEmbeddedServer(t)
			}
			target := echoUpstream(t)

			const blackout = 3 * time.Second
			var blackoutAt atomic.Int64
			fwdHost, fwdPort := startSabotageForwarder(t, ip, port, tc.tcp, func(name string) bool {
				if !strings.Contains(name, "axchg") {
					return false
				}
				seen := blackoutAt.Load()
				if seen == 0 {
					blackoutAt.CompareAndSwap(0, time.Now().UnixNano())
					seen = blackoutAt.Load()
				}
				return time.Since(time.Unix(0, seen)) < blackout
			})

			mode := &atomic.Int32{}
			cfg := config{
				domain:    "files.test",
				pass:      secret,
				dnsServer: fwdHost,
				dnsPort:   fwdPort,
				tcp:       tc.tcp,
				udpOnly:   !tc.tcp,
				// One shot per axchg call: the worker retry loop (where E4
				// lives) must see transport errors at a deterministic cadence
				// inside the blackout — the resolver's own retry stack would
				// smear a single worker-level failure across most of the
				// outage window and hide the patience expiry.
				retries:        1,
				pollMin:        time.Millisecond,
				pollMax:        10 * time.Millisecond,
				targetTimeout:  time.Second,
				protocolMode:   mode,
				queryScheduler: newFairQueryScheduler(8),
				dnsPathKnown:   true,
				// Force several patience expiries inside the blackout below
				// instead of waiting out the production 30-60s budgets.
				transportPatienceOverride: 400 * time.Millisecond,
			}
			if !tc.tcp {
				// Pin the minimal (v2) wire shape for the UDP run: on the
				// modern v3+/UDP path the adaptive fragment-shrink cascade
				// in exchangeWithBudget absorbs a whole blackout inside one
				// axchg call (each budget reduction rides a 250-750ms retry
				// backoff), so the worker retry loop — where E4 lives —
				// would never see a transport error to reset on. The fully
				// negotiated v5 path is covered by the tcp variant, which
				// never fragments.
				mode.Store(agentProtocolV2)
			}
			r := newTxtResolver(cfg)
			t.Cleanup(r.close)
			r.timeout = 200 * time.Millisecond
			logSink := captureAxchgLog(t)
			agent := &testAgent{cfg: cfg, resolver: r, stop: make(chan struct{})}
			agent.wg.Add(1)
			go agent.pollLoop()
			t.Cleanup(func() { agent.stopAndWait(t) })

			op := socks5Connect(t, socks, secret, target)
			defer op.Close()
			op.SetDeadline(time.Now().Add(60 * time.Second))
			payload := make([]byte, 32000)
			for i := range payload {
				payload[i] = byte(i)
			}
			writeDone := make(chan error, 1)
			go func() { _, err := op.Write(payload); writeDone <- err }()
			got := make([]byte, len(payload))
			_, err := io.ReadFull(op, got)
			if err != nil {
				t.Fatalf("stream broke across the DNS outage (want pause-not-EOF): %v", err)
			}
			if werr := <-writeDone; werr != nil {
				t.Fatal(werr)
			}
			// (2) SHA-exact byte stream across the reset.
			if !bytes.Equal(got, payload) {
				t.Fatal("SOCKS stream changed bytes across the partial reset")
			}
			if sumWant, sumGot := sha256.Sum256(payload), sha256.Sum256(got); sumWant != sumGot {
				t.Fatal("SHA-256 mismatch across the partial reset")
			}
			// (1) no EOF mid-transfer and the operator's connection survives
			// the reset fully alive: a fresh echo must still round-trip.
			ping := []byte("post-reset-ping")
			if _, err := op.Write(ping); err != nil {
				t.Fatalf("operator conn dead after transfer: %v", err)
			}
			echo := make([]byte, len(ping))
			if _, err := io.ReadFull(op, echo); err != nil {
				t.Fatalf("operator conn EOF after transfer: %v", err)
			}
			if !bytes.Equal(echo, ping) {
				t.Fatal("post-reset ping echoed wrong bytes")
			}
			// (3) partial resets — never a fatal axchg close — kept the
			// stream alive ("axchg cid=.. (%d attempts): " is the fatal line).
			log := logSink.String()
			if !strings.Contains(log, "partial reset after") {
				t.Fatalf("no partial reset reported across a %v blackout: %q", blackout, log)
			}
			if !strings.Contains(log, "(epoch") {
				t.Fatalf("partial reset report lacks the session epoch: %q", log)
			}
			if strings.Contains(log, " attempts)") {
				t.Fatalf("fatal axchg close during the outage: %q", log)
			}
		})
	}
}

// TestBackpressureRetryDelayShape pins the refused-run resend pacing
// ("ERR seq" with no cursor progress): the first stall retries almost at
// once (a resync usually proves progress and the next run then lands), while
// persistent refusals back off geometrically to a 350ms ceiling. The old flat
// 5-25ms resend could spin a stranded holder at hundreds of rounds per
// second — a self-generated DNS storm (BUG-5) exactly when the server is
// asking the client to slow down.
func TestBackpressureRetryDelayShape(t *testing.T) {
	if d := backpressureRetryDelay(0); d <= 0 || d > 10*time.Millisecond {
		t.Fatalf("stalls=0 delay %v, want (0,10ms]", d)
	}
	prevHi := time.Duration(0)
	for stalls := 1; stalls <= 9; stalls++ {
		hi := time.Duration(0)
		for i := 0; i < 300; i++ {
			d := backpressureRetryDelay(stalls)
			if d <= 0 {
				t.Fatalf("stalls=%d delay %v, want > 0", stalls, d)
			}
			if d > hi {
				hi = d
			}
		}
		if hi > 350*time.Millisecond {
			t.Fatalf("stalls=%d max delay %v, want <= 350ms", stalls, hi)
		}
		// The distinct growth stages (1..5) must escalate monotonically;
		// the capped tail (6+) shares the 350ms ceiling and its sampled max
		// is the same in expectation, so only the distinct stages are ordered.
		if stalls <= 5 && hi < prevHi {
			t.Fatalf("stalls=%d max delay %v shrank below previous stage %v — pacing must escalate, not flap", stalls, hi, prevHi)
		}
		if stalls <= 5 {
			prevHi = hi
		}
	}
}

// TestExtraUplinkKillSwitch pins the C1 operational knob: -extra-uplink=false
// (or GDNS2TCP_EXTRA_UPLINK=false through the D1 "flag > env > default"
// contract) makes the agent skip the ADDITIONAL bundle presentation entirely —
// every write run becomes classic QNAME chunks and the byte stream is
// unchanged. This doubles as the BUG-7 attribution arm ("what does the C1
// fallback path itself cost?").
func TestExtraUplinkKillSwitch(t *testing.T) {
	// Env layer: the generic override machinery must parse the new flag's env.
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	var on bool
	fs.BoolVar(&on, "extra-uplink", true, "")
	t.Setenv("GDNS2TCP_EXTRA_UPLINK", "false")
	applyEnvOverrides(fs)
	if on {
		t.Fatal("GDNS2TCP_EXTRA_UPLINK=false did not reach the extra-uplink flag")
	}

	// Behavior layer: with the process knob off, a probing session reports the
	// presentation disabled without any downgrade event.
	extraUplinkAllowed.Store(false)
	defer extraUplinkAllowed.Store(true)
	ts := &tunnelSession{}
	if ts.extraUplinkEnabled() {
		t.Fatal("extraUplinkEnabled() true with the kill-switch off")
	}
	if !ts.disableExtraUplink() {
		t.Fatal("disableExtraUplink() must still bookkeep the probing->off transition")
	}
	extraUplinkAllowed.Store(true)
	fresh := &tunnelSession{} // ts itself already transitioned probing->off above
	if !fresh.extraUplinkEnabled() {
		t.Fatal("extraUplinkEnabled() false with the kill-switch on and no downgrade")
	}
}
