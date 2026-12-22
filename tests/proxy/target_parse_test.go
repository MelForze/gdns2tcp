package proxy_test

import (
	"net"
	"strconv"
	"strings"
	"testing"

	gproxy "gdns2tcp/internal/proxy"
)

// TIER F (reverse SOCKS-tunnel): the rconnect channel verb carries a
// "host:port" target in the QNAME. ParseTarget is the single validation
// gate both sides run before the target is encoded onto the wire or dialed
// (server side), so its accept/reject matrix is pinned here.

func TestParseTargetAccepts(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string // canonical host:port the server will dial
	}{
		{"127.0.0.1:80", "127.0.0.1:80"},
		{"10.0.0.5:3389", "10.0.0.5:3389"},
		{"example.com:8443", "example.com:8443"},
		{"[::1]:9050", "[::1]:9050"},
		{"[2001:db8::1]:22", "[2001:db8::1]:22"},
		{" host:22 ", "host:22"}, // outer whitespace is trimmed at parse time
	} {
		host, port, err := gproxy.ParseTarget(tc.in)
		if err != nil {
			t.Fatalf("ParseTarget(%q) rejected a valid target: %v", tc.in, err)
		}
		if got := net.JoinHostPort(host, strconv.Itoa(port)); got != tc.want {
			t.Fatalf("ParseTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseTargetRejects(t *testing.T) {
	big := "h" + strings.Repeat("o", gproxy.MaxTargetBytes) + ".example.com:80"
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"no port", "host"},
		{"empty host", ":80"},
		{"port zero", "host:0"},
		{"port too big", "host:65536"},
		{"non numeric port", "host:https"},
		{"whitespace inside", "ho st:80"},
		{"newline inside", "ho\nst:80"},
		{"over max size", big},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := gproxy.ParseTarget(tc.in); err == nil {
				t.Fatalf("ParseTarget(%q) accepted a malformed target", tc.in)
			}
		})
	}
}
