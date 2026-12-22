package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gdns2tcp/internal/dnshelpers"
	gproxy "gdns2tcp/internal/proxy"
)

// This file drives the C1 ADDITIONAL-section uplink through the FULL product
// path (operator SOCKS -> server -> agent behind a sabotage relay -> echo
// target) for the three channel fates the contract names:
//
//	(A) the channel is preserved end to end — the run bundles must actually
//	    ride the extra section (it may NOT sit unused) and the stream is
//	    SHA-exact;
//	(B) the channel dies BETWEEN the probe and a later use (the relay strips
//	    ADDITIONAL after a few bundled queries went through) — a silent
//	    mid-run downgrade to QNAME chunks, byte stream untouched;
//	(C) the channel NEVER carried bundles (every bundled query is dropped —
//	    the "route that eats large queries in silence" mode) — the worker's
//	    blind fallback, again silent and byte-exact.
//
// Every scenario asserts one user-visible contract: no error surface,
// SHA-256-exact transfer, a live connection afterwards.

// queryBundleFrames counts the C1 frames carried in a query's ADDITIONAL
// section (0 when there is no bundle record, -1 when undecodable).
func queryBundleFrames(q *dns.Msg) int {
	for _, rr := range q.Extra {
		if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET {
			cts, err := gproxy.DecodeExtraUplinkFrames(dnshelpers.TXTStringParts(txt.Txt))
			if err != nil {
				return -1
			}
			return len(cts)
		}
	}
	return 0
}

// startUplinkRelay fronts a real embedded server with a forwarding DNS whose
// sabotage callback decides per query: drop it in silence, or strip its
// ADDITIONAL TXT record (the bundle is "lost in transit"; the EDNS OPT
// stays, so the query keeps its historic shape for the server).
func startUplinkRelay(t *testing.T, realIP, realPort string, tcp bool, sabotage func(q *dns.Msg) (drop, strip bool)) (string, string) {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		drop, strip := sabotage(q)
		if drop {
			return
		}
		if strip {
			keep := q.Extra[:0]
			for _, rr := range q.Extra {
				if _, isTXT := rr.(*dns.TXT); !isTXT {
					keep = append(keep, rr)
				}
			}
			q.Extra = keep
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

// startUplinkRelayLossy is startUplinkRelay plus the live VPS network
// profile of the failing run: the lossy forwarder drops 5% of ANSWERS
// (never queries), and after `stripAfter` bundled queries the ADDITIONAL
// section stops arriving (the live hop strips it — fallback signal seen).
func startUplinkRelayLossy(t *testing.T, realIP, realPort string, dropAnswersPct, stripAfter int) (string, string, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var bundleSeen, answersSeen, answersDropped atomic.Int64
	sabotage := func(q *dns.Msg) (bool, bool) {
		if queryBundleFrames(q) > 0 {
			if bundleSeen.Add(1) <= int64(stripAfter) {
				return false, false
			}
			return false, true
		}
		return false, false
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		drop, strip := sabotage(q)
		if drop {
			return
		}
		if strip {
			keep := q.Extra[:0]
			for _, rr := range q.Extra {
				if _, isTXT := rr.(*dns.TXT); !isTXT {
					keep = append(keep, rr)
				}
			}
			q.Extra = keep
		}
		client := dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 8192}
		resp, _, err := client.Exchange(q, net.JoinHostPort(realIP, realPort))
		if err == nil {
			// Spread losses deterministically across each hundred answers.
			// UnixNano()%100 is always zero with Windows' 100 ns wall clock,
			// which turned a 5% loss fixture into a complete blackhole.
			if (answersSeen.Add(1)%100)*int64(dropAnswersPct)%100 < int64(dropAnswersPct) {
				answersDropped.Add(1)
				return // lost answer — the live forwarder's exact policy
			}
			_ = w.WriteMsg(resp)
		}
	})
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
	return host, port, &bundleSeen, &answersDropped
}

// uplinkE2EAgent runs the agent's poll loop against the given relay and
// returns the captured worker log sink. The resolver timeout is pinned low
// so scenario (C)'s swallowed queries time out inside the test's lifetime.
func uplinkE2EAgent(t *testing.T, cfg config) *syncLog {
	t.Helper()
	cfg.protocolMode = &atomic.Int32{}
	if !cfg.tcp {
		// Like the E4 UDP runs: pin the minimal (v2) wire so the adaptive
		// fragment-shrink cascade cannot absorb transport failures inside
		// one axchg call — the worker retry loop must SEE the sabotage.
		cfg.protocolMode.Store(agentProtocolV2)
	}
	if cfg.retries < 1 {
		cfg.retries = 1
	}
	cfg.pollMin = time.Millisecond
	cfg.pollMax = 10 * time.Millisecond
	cfg.targetTimeout = time.Second
	cfg.queryScheduler = newFairQueryScheduler(8)
	cfg.dnsPathKnown = true
	logSink := captureAxchgLog(t)
	r := newTxtResolver(cfg)
	t.Cleanup(r.close)
	r.timeout = 200 * time.Millisecond
	agent := &testAgent{cfg: cfg, resolver: r, stop: make(chan struct{})}
	agent.wg.Add(1)
	go agent.pollLoop()
	t.Cleanup(func() { agent.stopAndWait(t) })
	return logSink
}

// uplinkE2ETransfer pushes n bytes through the SOCKS connection to the echo
// target and back and requires a byte-exact (and SHA-exact) round trip plus
// a live connection afterwards.
func uplinkE2ETransfer(t *testing.T, op net.Conn, n int) {
	t.Helper()
	op.SetDeadline(time.Now().Add(90 * time.Second))
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeDone := make(chan error, 1)
	go func() { _, err := op.Write(payload); writeDone <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(op, got); err != nil {
		t.Fatalf("stream broke (want the byte stream untouched): %v", err)
	}
	if werr := <-writeDone; werr != nil {
		t.Fatal(werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("SOCKS stream changed bytes")
	}
	if sumWant, sumGot := sha256.Sum256(payload), sha256.Sum256(got); sumWant != sumGot {
		t.Fatal("SHA-256 mismatch")
	}
	ping := []byte("post-transfer-ping")
	if _, err := op.Write(ping); err != nil {
		t.Fatalf("operator conn dead after transfer: %v", err)
	}
	echo := make([]byte, len(ping))
	if _, err := io.ReadFull(op, echo); err != nil {
		t.Fatalf("operator conn EOF after transfer: %v", err)
	}
	if !bytes.Equal(echo, ping) {
		t.Fatal("post-transfer ping echoed wrong bytes")
	}
}

// TestExtraUplinkE2EPreservedChannelBundlesRuns is fate (A) on a clean
// channel: write runs must actually ride the ADDITIONAL bundles — multi-
// chunk bundles included — and nothing may fall back.
func TestExtraUplinkE2EPreservedChannelBundlesRuns(t *testing.T) {
	ip, port, socks, secret := startTCPEmbeddedServer(t)
	target := echoUpstream(t)
	var withBundle, multiFrame atomic.Int64
	fwdHost, fwdPort := startUplinkRelay(t, ip, port, true, func(q *dns.Msg) (bool, bool) {
		switch frames := queryBundleFrames(q); {
		case frames > 1:
			multiFrame.Add(1)
			fallthrough
		case frames == 1:
			withBundle.Add(1)
		}
		return false, false
	})
	logSink := uplinkE2EAgent(t, config{
		domain:    "files.test",
		pass:      secret,
		dnsServer: fwdHost,
		dnsPort:   fwdPort,
		tcp:       true,
	})
	op := socks5Connect(t, socks, secret, target)
	defer op.Close()
	uplinkE2ETransfer(t, op, 32000)

	if withBundle.Load() == 0 {
		t.Fatal("no write run used the ADDITIONAL uplink on a clean channel (C1 dead code)")
	}
	if multiFrame.Load() == 0 {
		t.Fatal("no multi-chunk bundle was ever sent (run batching broken)")
	}
	log := logSink.String()
	if strings.Contains(log, "falling back") {
		t.Fatalf("silent fallback fired on a clean channel:\n%s", log)
	}
	if strings.Contains(log, "attempts):") {
		t.Fatalf("fatal axchg line on a clean channel:\n%s", log)
	}
	t.Logf("bundled queries=%d multi-chunk=%d", withBundle.Load(), multiFrame.Load())
}

// TestExtraUplinkE2ELostBetweenProbeAndUse is fate (B): the first bundled
// runs land (the channel WAS proven), then the route starts stripping the
// ADDITIONAL section mid-stream. The tunnel must downgrade silently to QNAME
// chunks — the same sealed bytes — and the stream stays SHA-exact.
func TestExtraUplinkE2ELostBetweenProbeAndUse(t *testing.T) {
	ip, port, socks, secret := startEmbeddedServer(t)
	target := echoUpstream(t)
	var passed, stripped atomic.Int64
	fwdHost, fwdPort := startUplinkRelay(t, ip, port, false, func(q *dns.Msg) (bool, bool) {
		if queryBundleFrames(q) <= 0 {
			return false, false
		}
		// The probe's first bundled runs pass; then the channel dies.
		if passed.Add(1) <= 2 {
			return false, false
		}
		stripped.Add(1)
		return false, true
	})
	logSink := uplinkE2EAgent(t, config{
		domain:    "files.test",
		pass:      secret,
		dnsServer: fwdHost,
		dnsPort:   fwdPort,
		udpOnly:   true,
	})
	op := socks5Connect(t, socks, secret, target)
	defer op.Close()
	uplinkE2ETransfer(t, op, 24000)

	if passed.Load() < 2 || stripped.Load() == 0 {
		t.Fatalf("scenarios misfired: passed=%d stripped=%d (want >=2 bundled runs before the cut)", passed.Load(), stripped.Load())
	}
	log := logSink.String()
	if !strings.Contains(log, "ADDITIONAL uplink not preserved by route/peer; falling back to QNAME chunks") {
		t.Fatalf("no silent downgrade after the channel died:\n%s", log)
	}
	if strings.Contains(log, "attempts):") {
		t.Fatalf("fatal axchg line during the silent downgrade:\n%s", log)
	}
	t.Logf("bundled passed=%d stripped=%d", passed.Load(), stripped.Load())
}

// TestExtraUplinkE2ENeverPreservedDropsBundledQueries is fate (C): every
// bundled query dies in silence (no answer at all — the 512 B-buffer route).
// After the blind-fail threshold the worker pins classic chunks and the
// stream completes untouched.
func TestExtraUplinkE2ENeverPreservedDropsBundledQueries(t *testing.T) {
	ip, port, socks, secret := startEmbeddedServer(t)
	target := echoUpstream(t)
	var dropped atomic.Int64
	fwdHost, fwdPort := startUplinkRelay(t, ip, port, false, func(q *dns.Msg) (bool, bool) {
		if queryBundleFrames(q) != 0 {
			dropped.Add(1)
			return true, false
		}
		return false, false
	})
	logSink := uplinkE2EAgent(t, config{
		domain:    "files.test",
		pass:      secret,
		dnsServer: fwdHost,
		dnsPort:   fwdPort,
		udpOnly:   true,
	})
	op := socks5Connect(t, socks, secret, target)
	defer op.Close()
	uplinkE2ETransfer(t, op, 24000)

	if dropped.Load() < 3 {
		t.Fatalf("only %d bundled queries were dropped — the blind fallback never saw its threshold", dropped.Load())
	}
	log := logSink.String()
	if !strings.Contains(log, "bundled queries unanswered (route drops large queries?); falling back to QNAME chunks") {
		t.Fatalf("no silent blind fallback after the swallowed queries:\n%s", log)
	}
	if strings.Contains(log, "attempts):") {
		t.Fatalf("fatal axchg line during the silent downgrade:\n%s", log)
	}
	t.Logf("dropped bundled queries=%d", dropped.Load())
}

// TestExtraUplinkE2EBulkDepth is the deep-stream repro of the live treatment
// failure ("ERR seq" mid-GET): bulk pump through the full path at GET scale
// (thousands of 8-chunk jobs, hex widths rolling several times) with the
// LIVE production cadence — the default retry stack (5) and natural hedging,
// and C1 downgrade pressure on top. The byte stream must stay SHA-exact
// through every sawtooth at scale, or this pins the exact failing shape.
func TestExtraUplinkE2EBulkDepth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		split bool // ADDITIONAL dies right after the probe (live scenario)
	}{
		{name: "preserved"},
		{name: "downgraded", split: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, port, socks, secret := startEmbeddedServer(t)
			target := echoUpstream(t)
			var passed atomic.Int64
			fwdHost, fwdPort := startUplinkRelay(t, ip, port, false, func(q *dns.Msg) (bool, bool) {
				if queryBundleFrames(q) <= 0 {
					return false, false
				}
				if !tc.split || passed.Add(1) <= 2 {
					return false, false
				}
				return false, true
			})
			logSink := uplinkE2EAgent(t, config{
				domain:    "files.test",
				pass:      secret,
				dnsServer: fwdHost,
				dnsPort:   fwdPort,
				udpOnly:   true,
				// Live production cadence: the agent runs with the default
				// retry stack (5) — the shape the failing VPS run used.
				retries: 5,
			})
			_ = logSink
			op := socks5Connect(t, socks, secret, target)
			defer op.Close()
			uplinkE2ETransfer(t, op, 1024*1024)
			if strings.Contains(logSink.String(), "attempts):") {
				t.Fatalf("fatal axchg teardown at bulk depth:\n%s", tailLines(logSink.String(), 12))
			}
		})
	}
}

// TestExtraUplinkE2EBulkLossyNetwork reproduces the LIVE failure profile:
// 5% lost ANSWERS + ADDITIONAL stripped right after the probe + the default
// retry stack + a 2 MB transfer (23k chunks, several hex-width rollings).
// The prior waves' invariant: SHA-exact through ANY network sawtooth.
func TestExtraUplinkE2EBulkLossyNetwork(t *testing.T) {
	for _, tc := range []struct {
		name       string
		stripAfter int
	}{{"loss only", 1 << 30}, {"loss + downgrade", 2}} {
		t.Run(tc.name, func(t *testing.T) { bulkLossyOnce(t, tc.stripAfter) })
	}
}

func bulkLossyOnce(t *testing.T, stripAfter int) {
	ip, port, socks, secret := startEmbeddedServer(t)
	target := echoUpstream(t)
	fwdHost, fwdPort, bundles, dropped := startUplinkRelayLossy(t, ip, port, 5, stripAfter)
	logSink := uplinkE2EAgent(t, config{
		domain:    "files.test",
		pass:      secret,
		dnsServer: fwdHost,
		dnsPort:   fwdPort,
		udpOnly:   true,
		retries:   5,
	})
	op := socks5Connect(t, socks, secret, target)
	defer op.Close()
	uplinkE2ETransfer(t, op, 2*1024*1024)
	if dropped.Load() == 0 {
		t.Fatal("lossy relay did not drop any answers")
	}
	log := logSink.String()
	t.Logf("bundles seen=%d answers dropped=%d", bundles.Load(), dropped.Load())
	if strings.Contains(log, "axchg cid=") {
		t.Logf("agent log tail:\n%s", tailLines(log, 16))
	}
	if strings.Contains(log, "attempts):") {
		t.Fatalf("REPRO: fatal axchg teardown at bulk depth under loss:\n%s", tailLines(log, 16))
	}
}

// tailLines renders the last n lines of a captured log for failure dumps.
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
