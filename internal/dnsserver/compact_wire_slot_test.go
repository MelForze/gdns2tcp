package dnsserver

import (
	"net"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// TestCompactWireSlotLifecycle covers the v4 compact-wire slot registry:
// allocation (idempotent across aopen retransmits), resolution from axchg
// labels, MAC binding to the resolved tunnel's keys, and teardown freeing
// the alias so a later slot never resolves to a closed tunnel.
func TestCompactWireSlotLifecycle(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	authArgs := func(command string, payload ...string) []string {
		ts := protocol.CurrentTimestamp(now)
		token := protocol.AuthToken(testSecret, testDomain, command, ts, payload)
		return append(append([]string{}, payload...), ts, token)
	}

	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatalf("enqueueOpen: %v", err)
	}
	pollID := "0123456789abcdef"
	// Hand the tunnel's lease to this pollID the way a successful apoll
	// would, so the aopen handler takes the lease-converted path.
	rc.mu.Lock()
	rc.leaseID = pollID
	rc.leaseExpires = now.Add(time.Minute)
	rc.leaseModern = true
	rc.mu.Unlock()

	// v4 aopen asks for (and must receive) a slot alias.
	got := s.proxyAgentOpen(authArgs("aopen", cid, pollID, "ok", "v4"), now)
	if len(got) != 1 || !strings.HasPrefix(got[0], "OK ") {
		t.Fatalf("v4 aopen reply=%v, want \"OK <slot>\"", got)
	}
	slot := strings.TrimPrefix(got[0], "OK ")
	if !gproxy.ValidWireSlot(slot) {
		t.Fatalf("slot %q is not a well-formed v4 slot label", slot)
	}
	if s.reverse.conns[slot] != rc {
		t.Fatal("slot alias does not resolve to its reverseConn")
	}
	if slot == cid {
		t.Fatal("slot must differ from the cid it aliases")
	}

	// Retransmitted aopen is idempotent: same slot back, no duplicate alias.
	got = s.proxyAgentOpen(authArgs("aopen", cid, pollID, "ok", "v4"), now)
	if len(got) != 1 || got[0] != "OK "+slot {
		t.Fatalf("aopen retransmit reply=%v, want idempotent %q", got, "OK "+slot)
	}

	// axchg addresses the tunnel by its slot: a valid session MAC (bound to
	// the resolved rc's key) gets ACK, a foreign MAC gets rejected — which
	// proves the label resolved to THIS tunnel's state.
	nonce := uint64(1)
	args := []string{slot, "0", "1", protocol.SessionMAC(rc.sessionKey, "axchg", nonce)}
	resp := s.proxyAgentExchange(args, now, nil)
	if len(resp) == 0 || resp[0] == "CLOSED" || resp[0] == proxyAuthFailResponse {
		t.Fatalf("slot axchg reply=%v, want ACK-bound response", resp)
	}
	if !strings.HasPrefix(resp[0], "ACK") {
		t.Fatalf("slot axchg first segment=%v, want ACK", resp)
	}
	badMAC := protocol.SessionMAC(protocol.DeriveSessionKey(testSecret, "ffffffffffffffff"), "axchg", nonce)
	resp = s.proxyAgentExchange([]string{slot, "0", "1", badMAC}, now, nil)
	if len(resp) != 1 || resp[0] != proxyAuthFailResponse {
		t.Fatalf("foreign MAC reply=%v, want %q", resp, proxyAuthFailResponse)
	}

	// Teardown must free the alias: a later query sees the same not-found
	// envelope as for an unknown cid, and the slot stays out of the pool.
	s.reverseCloseConn(cid, rc, "test teardown")
	if s.reverse.conns[slot] != nil {
		t.Fatal("slot alias survived tunnel teardown")
	}
	if s.reverse.slotLive != 0 {
		t.Fatalf("slotLive=%d after teardown, want 0", s.reverse.slotLive)
	}
	resp = s.proxyAgentExchange(args, now, nil)
	if len(resp) != 1 || resp[0] != "CLOSED" {
		t.Fatalf("post-teardown axchg reply=%v, want CLOSED", resp)
	}

	// A fresh tunnel gets its own alias (no cross-talk with the freed one).
	op2, peer2 := net.Pipe()
	defer peer2.Close()
	_, rc2, err := s.reverseEnqueueOpen("127.0.0.1:80", op2)
	if err != nil {
		t.Fatalf("enqueueOpen #2: %v", err)
	}
	s.reverse.mu.Lock()
	slot2 := s.reverse.allocSlotLocked(rc2)
	s.reverse.mu.Unlock()
	if !gproxy.ValidWireSlot(slot2) || slot2 == slot {
		t.Fatalf("second slot=%q, want fresh distinct label", slot2)
	}
}

// TestCompactWireAopenPlainKeepsLegacyReply pins that non-v4 peers still get
// the bare "OK" reply they parse — the slot is opt-in per handshake.
func TestCompactWireAopenPlainKeepsLegacyReply(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	authArgs := func(command string, payload ...string) []string {
		ts := protocol.CurrentTimestamp(now)
		token := protocol.AuthToken(testSecret, testDomain, command, ts, payload)
		return append(append([]string{}, payload...), ts, token)
	}
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatalf("enqueueOpen: %v", err)
	}
	pollID := "0123456789abcdef"
	rc.mu.Lock()
	rc.leaseID = pollID
	rc.leaseExpires = now.Add(time.Minute)
	rc.leaseModern = true
	rc.mu.Unlock()
	got := s.proxyAgentOpen(authArgs("aopen", cid, pollID, "ok"), now)
	if len(got) != 1 || got[0] != "OK" {
		t.Fatalf("legacy aopen reply=%v, want plain \"OK\"", got)
	}
	if s.reverse.slotLive != 0 {
		t.Fatalf("plain aopen must not allocate a slot (slotLive=%d)", s.reverse.slotLive)
	}
}
