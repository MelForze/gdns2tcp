package soak

import (
	"testing"
	"time"
)

// TestSoakChaosForwarderSigkill is chaos class (a): between the agent and
// the server sits a real OS process — a DNS stub forwarder, the same class
// of intermediary as the "fake resolver" in
// cmd/gdns2tcp-client/download_adaptive_test.go. Mid-transfer the harness
// SIGKILLs it (no shutdown, no FIN, its UDP port vanishes under the
// agent), leaves it dead for 2s, then brings a fresh process back on the
// SAME port. No human intervention: no agent restart, no stream re-dial,
// no operator action. The very same SOCKS stream must finish byte-exact.
//
// Local mechanics per remote abstraction:
//
//	"kill -9 forwarder"   -> SIGKILL the relay process (ICMP unreachable
//	                         and hard timeout classes land on the agent).
//	"bring it back"       -> re-exec the relay on the identic port.
func TestSoakChaosForwarderSigkill(t *testing.T) {
	const secret = "e2e-chaos-kill-secret"
	dl := soakDeadline(t, 120*time.Second)

	srv := soakStartServer(t, soakDomain, secret, true)
	srv.waitReady(t, secret, srv.dnsPort)
	fwd := startSoakForwarder(t, soakFreeUDPPort(t), srv.dnsPort)
	agent := soakStartAgent(t, soakDomain, secret, "127.0.0.1", fwd.listenPort)
	srv.waitReady(t, secret, fwd.listenPort) // full agent path through the stub
	src := soakStartSource(t)
	t.Logf("rig: server dns=127.0.0.1:%d socks=%s | forwarder pid %d: 127.0.0.1:%d -> 127.0.0.1:%d | agent metrics=%s",
		srv.dnsPort, srv.socksAdr, fwd.pid(), fwd.listenPort, fwd.upstreamPort, agent.metricsAdr)

	before := agent.counters(t)

	resCh, fire := soakStreamStart(srv.socksAdr, secret, src.addr, "SLOW", chaosStreamBytes, chaosTriggerBytes)
	awaitFireUntil(t, resCh, fire, dl, "case-a")

	// CHAOS: SIGKILL mid-transfer.
	killedAt := time.Now()
	victim := fwd.pid()
	fwd.kill9()
	time.Sleep(2 * time.Second)
	fwd.revive()
	t.Logf("chaos: forwarder pid %d SIGKILL'd at %s, dark 2s, fresh pid %d on 127.0.0.1:%d",
		victim, killedAt.Format("15:04:05.000"), fwd.pid(), fwd.listenPort)

	res := awaitStreamUntil(t, resCh, dl, "case-a")
	if res.Err != nil {
		t.Fatalf("same stream failed to self-recover after forwarder SIGKILL: %v (bytes=%d elapsed=%v maxPause=%v)",
			res.Err, res.Bytes, res.Elapsed, res.MaxGap)
	}
	t.Logf("same stream survived: sha256=%s (want %s) bytes=%d elapsed=%v maxPause=%v",
		res.Prefix, res.WantSHA[:16], res.Bytes, res.Elapsed, res.MaxGap)

	// The SIGKILL must demonstrably have bitten (a real pause, resumed).
	if res.MaxGap < time.Second {
		t.Fatalf("max inter-read pause %v is too small for a 2s kill window: chaos never disrupted DNS", res.MaxGap)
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
		t.Fatalf("agent recorded no transport failures during the chaos window; the kill did not bite (before=%v after=%v)", before, after)
	}

	// Trivial traffic afterwards proves the recovered path is healthy too.
	if echoErr := soakEchoTransfer(t, srv.socksAdr, secret, soakStartEchoTarget(t), 32<<10); echoErr != nil {
		t.Fatalf("echo after recovery: %v", echoErr)
	}
	assertQuiet(t, "server", srv.logs, true)
	assertQuiet(t, "agent", agent.logs, true)
	assertQuiet(t, "forwarder", fwd.logs, true)
	for _, e := range []struct {
		n string
		s *logSpy
	}{{"server", srv.logs}, {"agent", agent.logs}, {"forwarder", fwd.logs}} {
		if hits := e.s.Scan(soakErrorPattern, 5); len(hits) > 0 {
			t.Logf("error-class log lines in %s during chaos (expected noise is acceptable here): %v", e.n, hits)
		}
	}
}
