package main

import (
	"os"
	"strings"
	"testing"
)

// D2 contract: the user's explicit -tcp / -udp-only transport choice must
// always win — auto-promotion is a no-op whenever either flag is set, otherwise
// (both unset) even a conclusive signal (delegation tcpRequired / TC=1
// truncation) may act. This is the single invariant that must never drift.

func TestCanAutoPromoteToTCPTruthTable(t *testing.T) {
	cases := []struct {
		tcp    bool
		udp    bool
		expect bool
	}{
		{false, false, true}, // nothing said -> auto may decide
		{true, false, false}, // explicit -tcp wins
		{false, true, false}, // explicit -udp-only wins
		{true, true, false},  // pathological but still: no auto
	}
	for _, c := range cases {
		if got := canAutoPromoteToTCP(c.tcp, c.udp); got != c.expect {
			t.Fatalf("canAutoPromoteToTCP(tcp=%v, udpOnly=%v)=%v want %v",
				c.tcp, c.udp, got, c.expect)
		}
	}
}

// TestTransportAutoGuardedBySinglePredicate is the red-trap for the D2
// integration: both promotion sites in main.go must consult the shared
// predicate rather than re-inlining their own !cfg.tcp && !cfg.udpOnly check,
// so a future edit to the rule can never make one site disagree with the other.
func TestTransportAutoGuardedBySinglePredicate(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)

	if got := strings.Count(src, "canAutoPromoteToTCP("); got != 2 {
		t.Fatalf("expected both auto-promotion sites to use canAutoPromoteToTCP, found %d", got)
	}
	// The old inline form must not survive anywhere near a "cfg.tcp = true"
	// auto-switch; a bare !cfg.tcp && !cfg.udpOnly reproduces the risk of one
	// site being updated and the other not.
	if strings.Contains(src, "!cfg.tcp && !cfg.udpOnly") {
		t.Fatal("found a stale inline transport guard in main.go; it must go through canAutoPromoteToTCP instead")
	}
}
