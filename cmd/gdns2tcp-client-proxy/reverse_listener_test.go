package main

import (
	"net"
	"strings"
	"testing"
)

// TIER F (reverse SOCKS-tunnel) agent-side flags: -reverse-listen
// LPORT[:host] paired with -reverse-target host:port (dialed by the SERVER),
// plus an optional source allow-list for the LAN-facing listeners. The
// parsing rules are pinned here because they are the security surface — the
// default bind must stay loopback-only and the pairing must fail loud.

func TestParseReverseForwardsPairs(t *testing.T) {
	fwds, err := parseReverseForwards("9001,9002", "db.internal:5432,10.0.0.5:22")
	if err != nil {
		t.Fatal(err)
	}
	if len(fwds) != 2 {
		t.Fatalf("got %d forwards, want 2", len(fwds))
	}
	// Bare LPORT binds loopback only — LAN exposure requires the explicit
	// host:port form.
	if fwds[0].listenAddr != "127.0.0.1:9001" {
		t.Fatalf("listen[0]=%q, want 127.0.0.1:9001 (loopback default)", fwds[0].listenAddr)
	}
	if fwds[0].target != "db.internal:5432" {
		t.Fatalf("target[0]=%q", fwds[0].target)
	}
	if fwds[1].listenAddr != "127.0.0.1:9002" || fwds[1].target != "10.0.0.5:22" {
		t.Fatalf("forward[1]=%+v", fwds[1])
	}

	fwds, err = parseReverseForwards("0.0.0.0:9003", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if fwds[0].listenAddr != "0.0.0.0:9003" {
		t.Fatalf("explicit bind host lost: %q", fwds[0].listenAddr)
	}
	// [::1]-style listen addresses keep their bracket form.
	fwds, err = parseReverseForwards("[::1]:0", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if fwds[0].listenAddr != "[::1]:0" {
		t.Fatalf("ipv6 listen addr=%q", fwds[0].listenAddr)
	}
	// Ephemeral port 0 is allowed (tests bind :0 and read back the port).
	if fwds, err = parseReverseForwards("0", "127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	} else if fwds[0].listenAddr != "127.0.0.1:0" {
		t.Fatalf("bare 0 listen addr=%q", fwds[0].listenAddr)
	}
}

func TestParseReverseForwardsEmptyMeansOff(t *testing.T) {
	fwds, err := parseReverseForwards("", "")
	if err != nil || fwds != nil {
		t.Fatalf("fwds=%v err=%v, want nil,nil (feature off)", fwds, err)
	}
}

func TestParseReverseForwardsRejects(t *testing.T) {
	for _, tc := range []struct{ name, listens, targets string }{
		{"count mismatch", "9001,9002", "127.0.0.1:80"},
		{"listen without target", "9001", ""},
		{"target without listen", "", "127.0.0.1:80"},
		{"empty host", ":9001", "127.0.0.1:80"},
		{"not a port", "notaport", "127.0.0.1:80"},
		{"port out of range", "70000", "127.0.0.1:80"},
		{"bad target", "9001", "no-port"},
		{"whitespace target", "9001", "ho st:80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseReverseForwards(tc.listens, tc.targets); err == nil {
				t.Fatalf("parseReverseForwards(%q,%q) accepted bad input", tc.listens, tc.targets)
			}
		})
	}
}

func TestReverseSourceAllowList(t *testing.T) {
	allow, err := parseCIDRList("127.0.0.1,10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if len(allow) != 2 {
		t.Fatalf("got %d allow entries, want 2", len(allow))
	}
	// Empty allow list: any source that can reach the bound address wins.
	if !reverseSourceAllowed(nil, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 9}) {
		t.Fatal("nil allow list must not filter sources")
	}
	if !reverseSourceAllowed(allow, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5}) {
		t.Fatal("exact IP entry must match")
	}
	if !reverseSourceAllowed(allow, &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 5}) {
		t.Fatal("CIDR entry must match")
	}
	if reverseSourceAllowed(allow, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 5}) {
		t.Fatal("off-allowlist source must be refused")
	}
	// A bare IPv6 address becomes a /128 prefix.
	allow6, err := parseCIDRList("::1")
	if err != nil {
		t.Fatal(err)
	}
	if !reverseSourceAllowed(allow6, &net.TCPAddr{IP: net.ParseIP("::1"), Port: 5}) {
		t.Fatal("ipv6 /128 entry must match")
	}
	for _, bad := range []string{"10.0.0.0/33", "not-an-ip", "1.2.3.4/8/16"} {
		if _, err := parseCIDRList(bad); err == nil {
			t.Fatalf("parseCIDRList(%q) accepted bad input", bad)
		}
	}
}

func TestReverseListenAddrRejectsEmptyHost(t *testing.T) {
	if _, err := reverseListenAddr(":9001"); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("err=%v, want a hint to write the host explicitly", err)
	}
}
