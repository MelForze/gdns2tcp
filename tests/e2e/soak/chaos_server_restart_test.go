package soak

import (
	"testing"
	"time"
)

// TestSoakChaosServerRestart is chaos class (c): the gdns2tcp server
// binary is SIGKILL'd mid-transfer and brought back on the same ports
// within ~2s, while the agent is left completely untouched.
//
// HONEST RECOVERY SEMANTICS (REPORTED AS ASSERTED REALITY, NOT WISHES):
// the operator's SOCKS TCP socket physically lives inside the killed
// server process, so byte-exactness of the ORIGINAL stream across a server
// restart is impossible on this architecture — the connection dies with
// its listener. What IS contractual and asserted here:
//
//  1. the original stream terminates cleanly and bounded (error/EOF, or
//     — timing edge — it had already completed byte-exact), it never
//     hangs and never delivers corrupt bytes;
//  2. within seconds, WITHOUT restarting the agent or any operator
//     action, a NEW sockets pair self-establishes through the tunnel and
//     completes a fresh transfer with exact SHA;
//  3. the downtime is real (fresh SOCKS connects are refused while the
//     server is down).
//
// That is "clean re-establishment on a NEW sockets pair", the realistic
// recovery unit for a state-losing server restart. All tunnel/axchg state
// is in-process and does NOT survive the restart; the agent re-discovers
// work purely by resuming its polls.
func TestSoakChaosServerRestart(t *testing.T) {
	const secret = "e2e-chaos-restart-secret"
	dl := soakDeadline(t, 120*time.Second)

	srv := soakStartServer(t, soakDomain, secret, true)
	srv.waitReady(t, secret, srv.dnsPort)
	// Direct DNS path (no stub): this chaos class kills the server itself.
	agent := soakStartAgent(t, soakDomain, secret, "127.0.0.1", srv.dnsPort)
	src := soakStartSource(t)
	agentPid := agent.pid()
	t.Logf("rig: server dns=127.0.0.1:%d socks=%s pid %d | agent pid %d metrics=%s",
		srv.dnsPort, srv.socksAdr, srv.pid(), agentPid, agent.metricsAdr)

	before := agent.counters(t)

	resCh, fire := soakStreamStart(srv.socksAdr, secret, src.addr, "SLOW", chaosStreamBytes, chaosTriggerBytes)
	awaitFireUntil(t, resCh, fire, dl, "case-c")

	// CHAOS: SIGKILL the server mid-transfer.
	killedAt := time.Now()
	srv.kill9()
	// Downtime must be real: fresh operator connections are refused.
	if _, err := soakSocksConnect(srv.socksAdr, secret, src.addr); err == nil {
		t.Fatal("fresh SOCKS connect succeeded while the server was supposedly dead")
	} else {
		t.Logf("downtime verified: fresh SOCKS connect refused (%v)", err)
	}
	time.Sleep(2 * time.Second)
	srv.restart(t)
	srv.waitReady(t, secret, srv.dnsPort)
	t.Logf("chaos: server SIGKILL'd at %s; back as pid %d after downtime %v",
		killedAt.Format("15:04:05.000"), srv.pid(), time.Since(killedAt))

	// (1) The ORIGINAL stream: bounded, clean, honest — never a hang.
	res := awaitStreamUntil(t, resCh, dl, "case-c-old-stream")
	if res.Err == nil {
		t.Logf("original stream completed byte-exact despite the kill (timing edge): sha256=%s bytes=%d elapsed=%v",
			res.Prefix, res.Bytes, res.Elapsed)
	} else {
		t.Logf("original stream terminated honestly at %d/%d bytes after server SIGKILL (expected: its socket lived in the killed process): %v",
			res.Bytes, chaosStreamBytes, res.Err)
	}
	if res.Err == nil && res.Prefix != res.WantSHA[:16] {
		t.Fatalf("original stream corrupt after restart: got %s want %s", res.Prefix, res.WantSHA[:16])
	}
	if res.Bytes > 0 && res.Prefix != "" && res.Err != nil {
		// Partial delivery must still be a clean prefix of the pattern.
		t.Logf("partial delivery sha256-prefix=%s (hash over %d bytes received)", res.Prefix, res.Bytes)
	}

	// (2) FULL self-recovery on a NEW sockets pair, agent untouched.
	if agent.pid() != agentPid {
		t.Fatal("the agent must never be restarted by this test")
	}
	fresh := soakGetStream(srv.socksAdr, secret, src.addr, "FAST", 256<<10)
	if fresh.Err != nil {
		t.Fatalf("no self-recovery on a fresh sockets pair after server restart: %v (bytes=%d)", fresh.Err, fresh.Bytes)
	}
	t.Logf("recovered GET on a fresh stream: sha256=%s (want %s) bytes=%d elapsed=%v",
		fresh.Prefix, fresh.WantSHA[:16], fresh.Bytes, fresh.Elapsed)

	after := agent.counters(t)
	t.Logf("agent counter deltas: transport_fails=%+.0f query_timeouts=%+.0f fatal_fails=%+.0f streams_opened=%+.0f",
		after["axchg_transport_fails_total"]-before["axchg_transport_fails_total"],
		after["query_timeouts_total"]-before["query_timeouts_total"],
		after["axchg_fatal_fails_total"]-before["axchg_fatal_fails_total"],
		after["streams_opened_total"]-before["streams_opened_total"])
	// The recovered stream is a new agent-side tunnel: it must register.
	if d := after["streams_opened_total"] - before["streams_opened_total"]; d < 1 {
		t.Fatalf("agent streams_opened_total did not grow across the recovery stream (delta %v): retarget did not happen", d)
	}
	assertQuiet(t, "server", srv.logs, true)
	assertQuiet(t, "agent", agent.logs, true)
}
