package soak

import (
	"testing"
	"time"
)

// chaosBlackhole is how long the stub DNS stops answering entirely. It is
// deliberately bounded UNDER the agent's transportPatience — the lowest
// profile is 30s (recursiveUDPTuning/recursiveTCPTuning), the direct
// profiles are 60s — so the code's contract says the stream must ride the
// outage out and CONTINUE afterwards (a pause, never an EOF).
const chaosBlackhole = 20 * time.Second

// TestSoakChaosDNSBlackhole is chaos class (b): the stub DNS stays alive
// but stops answering entirely — no REFUSED, no ICMP, just silence in both
// directions; every query from the agent simply expires. Exactly as the
// remote abstraction "a recursive resolver that went deaf", realized
// locally by the relay process swallowing all datagrams in "drop" mode.
// After chaosBlackhole the stub starts answering again mid-transfer and
// the SAME stream must finish byte-exact — length preserved, no truncation
// (the "pause, not an EOF" claim), without any intervention.
func TestSoakChaosDNSBlackhole(t *testing.T) {
	const secret = "e2e-chaos-blackhole-secret"
	dl := soakDeadline(t, 120*time.Second)

	srv := soakStartServer(t, soakDomain, secret, true)
	srv.waitReady(t, secret, srv.dnsPort)
	fwd := startSoakForwarder(t, soakFreeUDPPort(t), srv.dnsPort)
	agent := soakStartAgent(t, soakDomain, secret, "127.0.0.1", fwd.listenPort)
	srv.waitReady(t, secret, fwd.listenPort)
	src := soakStartSource(t)
	t.Logf("rig: server dns=127.0.0.1:%d socks=%s | forwarder pid %d: 127.0.0.1:%d -> 127.0.0.1:%d | agent metrics=%s",
		srv.dnsPort, srv.socksAdr, fwd.pid(), fwd.listenPort, fwd.upstreamPort, agent.metricsAdr)

	before := agent.counters(t)

	resCh, fire := soakStreamStart(srv.socksAdr, secret, src.addr, "SLOW", chaosStreamBytes, chaosTriggerBytes)
	awaitFireUntil(t, resCh, fire, dl, "case-b")

	// CHAOS: the DNS stub goes deaf mid-transfer and heals itself.
	dropAt := time.Now()
	fwd.setMode("drop")
	t.Logf("chaos: forwarder 127.0.0.1:%d entering blackhole at %s for %v (agent transportPatience >= 30s)",
		fwd.listenPort, dropAt.Format("15:04:05.000"), chaosBlackhole)
	time.Sleep(chaosBlackhole)
	fwd.setMode("pass")
	t.Logf("chaos: blackhole lifted after %v; DNS answers again", time.Since(dropAt))

	res := awaitStreamUntil(t, resCh, dl, "case-b")
	if res.Err != nil {
		t.Fatalf("blackhole must PAUSE the stream, not kill it: %v (bytes=%d elapsed=%v maxPause=%v)",
			res.Err, res.Bytes, res.Elapsed, res.MaxGap)
	}
	if res.Prefix != res.WantSHA[:16] {
		t.Fatalf("SHA mismatch after blackhole: got %s want %s", res.Prefix, res.WantSHA[:16])
	}
	t.Logf("same stream survived: sha256=%s (want %s) bytes=%d elapsed=%v maxPause=%v",
		res.Prefix, res.WantSHA[:16], res.Bytes, res.Elapsed, res.MaxGap)

	// The pause must be real: with zero DNS answers nothing can arrive, so
	// the longest silence between read advances reflects the blackhole.
	pauseFloor := chaosBlackhole - 5*time.Second
	if res.MaxGap < pauseFloor {
		t.Fatalf("expected a >=%v read pause proving the blackhole bit; observed max pause %v", pauseFloor, res.MaxGap)
	}
	if res.Elapsed < chaosBlackhole {
		t.Fatalf("elapsed %v < blackhole %v: timing inconsistent", res.Elapsed, chaosBlackhole)
	}
	after := agent.counters(t)
	delta := (after["axchg_transport_fails_total"] + after["query_timeouts_total"]) -
		(before["axchg_transport_fails_total"] + before["query_timeouts_total"])
	t.Logf("agent counter deltas: transport_fails=%+.0f query_timeouts=%+.0f fatal_fails=%+.0f streams_opened=%+.0f",
		after["axchg_transport_fails_total"]-before["axchg_transport_fails_total"],
		after["query_timeouts_total"]-before["query_timeouts_total"],
		after["axchg_fatal_fails_total"]-before["axchg_fatal_fails_total"],
		after["streams_opened_total"]-before["streams_opened_total"])
	if delta <= 0 {
		t.Fatalf("agent recorded no transport failures during the %v blackhole; chaos did not bite (before=%v after=%v)",
			chaosBlackhole, before, after)
	}
	assertQuiet(t, "server", srv.logs, true)
	assertQuiet(t, "agent", agent.logs, true)
	assertQuiet(t, "forwarder", fwd.logs, true)
}
