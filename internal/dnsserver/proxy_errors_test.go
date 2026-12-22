package dnsserver

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

// These are the error-shape and reverse-tunnel trust-model contracts that
// only ever got indirect coverage: operatorWriteError.Unwrap is what lets the
// teardown path classify a rare "curl_rc=28 / curl_rc=52" class failure via
// errors.As(net.Error) without string matching, classifyReverseDialError maps
// dial failures onto the reply words the agent aborts on, and
// reverseTargetAllowed is the security gate stopping a compromised agent from
// pivoting at unnamed internal addresses.

type fakeNetError struct {
	timeout bool
}

func (e fakeNetError) Error() string   { return "fake net error" }
func (e fakeNetError) Timeout() bool   { return e.timeout }
func (e fakeNetError) Temporary() bool { return false }

func TestOperatorWriteErrorUnwrapContract(t *testing.T) {
	inner := errors.New("writev: broken pipe")
	e := &operatorWriteError{"opwrite-eof", inner}

	// Error() must name the machine-scannable marker AND the cause.
	msg := e.Error()
	if msg != "opwrite-eof: writev: broken pipe" {
		t.Fatalf("Error() render drift (marker text is telemetry surface): %q", msg)
	}

	// Unwrap must expose the cause so errors.Is/As-based classification works.
	if !errors.Is(e, inner) {
		t.Fatal("errors.Is cannot see the wrapped cause: Unwrap broken")
	}
	// A net.Error cause must stay visible through the wrap chain -- this is
	// exactly how teardown distinguishes the timeout-class ("curl_rc=28")
	// failures from plain disconnects without string matching.
	var ne net.Error
	wrapped := fmt.Errorf("teardown: %w", &operatorWriteError{"opwrite-eof", fakeNetError{}})
	if !errors.As(wrapped, &ne) {
		t.Fatal("errors.As(net.Error) lost through the wrap chain")
	}

	// A net.Error timeout cause must classify as a timeout through the chain.
	te := &operatorWriteError{"opwrite-timeout", fakeNetError{timeout: true}}
	var ne2 net.Error
	if !errors.As(te, &ne2) || !ne2.Timeout() {
		t.Fatal("timeout net.Error lost through operatorWriteError")
	}
}

func TestClassifyReverseDialError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"timeout", fakeNetError{timeout: true}, "ERR timeout"},
		{"wrapped timeout", fmt.Errorf("dial: %w", fakeNetError{timeout: true}), "ERR timeout"},
		{"refused unix", errors.New("dial tcp 127.0.0.1:1: connect: connection refused"), "ERR refused"},
		{"refused windows", errors.New("No connection could be made because the target machine actively refused it"), "ERR refused"},
		{"refused wrapped", fmt.Errorf("rconnect: %w", errors.New("Connection Refused")), "ERR refused"},
		{"unreachable", errors.New("dial tcp: no route to host"), "ERR unreachable"},
		{"eof", errors.New("unexpected EOF"), "ERR unreachable"},
		// A non-timeout net.Error must NOT be reported as timeout.
		{"non-timeout net.Error", fakeNetError{timeout: false}, "ERR unreachable"},
	}
	for _, c := range cases {
		if got := classifyReverseDialError(c.err); got != c.want {
			t.Fatalf("classifyReverseDialError(%v) [%s] = %q want %q", c.err, c.name, got, c.want)
		}
	}
}

func TestReverseTargetAllowedTrustModel(t *testing.T) {
	// A nil map keeps the SOCKS trust model: the shared secret fully
	// authorizes any target.
	s := &Server{}
	if !s.reverseTargetAllowed("anything.example.com:22") {
		t.Fatal("nil allowlist must allow all targets")
	}

	// With the flag set only the listed host:port entries are reachable.
	allow, err := normalizeReverseTargets([]string{"db.internal:5432", "Cache.Example.COM:6379"})
	if err != nil {
		t.Fatal(err)
	}
	s2 := &Server{reverseAllowTargets: allow}
	for _, ok := range []string{"db.internal:5432", "cache.example.com:6379"} {
		if !s2.reverseTargetAllowed(ok) {
			t.Fatalf("listed target %q must be allowed", ok)
		}
	}
	for _, bad := range []string{
		"db.internal:5433",     // other port
		"other.internal:5432",  // other host
		"db.internal",          // missing port
		"",                     // empty
		"db.internal:5432 ",    // trailing space key mismatch
		"metadata.internal:80", // classic pivot target
	} {
		if s2.reverseTargetAllowed(bad) {
			t.Fatalf("unlisted target %q must be denied", bad)
		}
	}
}

func TestNormalizeReverseTargetsRejectsMalformed(t *testing.T) {
	for _, bad := range []string{
		"",
		"no-port.example.com",
		"host:0",
		"host:70000",
		"host:abc",
	} {
		if _, err := normalizeReverseTargets([]string{bad}); err == nil {
			t.Fatalf("normalizeReverseTargets(%q) must error", bad)
		}
	}
	// One bad entry poisons the whole list (fail closed).
	if _, err := normalizeReverseTargets([]string{"good.example.com:80", "bad"}); err == nil {
		t.Fatal("a malformed entry must fail the whole normalization")
	}
}
