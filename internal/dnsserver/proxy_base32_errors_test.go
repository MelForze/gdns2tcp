package dnsserver

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
)

// TestProxyAgentBase32ErrorSignatures pins the exact "ERR illegal base32
// data at input byte N" strings the server relays to agents. These lines
// show up verbatim in agent logs (users diagnose the byte index N), so
// the fingerprint and the index fidelity are part of the observable
// behavior. See audit discussions 2026-11-27.
func TestProxyAgentBase32ErrorSignatures(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()

	op, peer := net.Pipe()
	defer op.Close()
	defer peer.Close()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatal(err)
	}
	key := rc.sessionKey

	// A corrupt character sits exactly at its own index after the
	// joined-label decode, no matter how the label stream is split.
	corruptLabel := "abcdefghij1lmnop"       // '1' at index 10
	multiA, multiB := "abcdefgh", "ij1mnopq" // joined '1' at index 10
	b64Label := "abcd+efg"                   // '+' at index 4
	hyphenLabel := "abcd-efg"                // IDN/punycode-style '-' at index 4

	writeArgs := func(dataLabels ...string) []string {
		return append(append([]string{cid, "1"}, dataLabels...), protocol.SessionMAC(key, "awrite", 1))
	}
	// Each exchange case needs its own read nonce: responses are cached
	// per nonce for retry idempotency (F-4), so a duplicate nonce would
	// replay the first case's answer instead of decoding fresh.
	exchangeArgs := func(nonce uint64, dataLabels ...string) []string {
		return append(append([]string{cid, "1"}, dataLabels...),
			strconv.FormatUint(nonce, 16), protocol.SessionMAC(key, "axchg", nonce))
	}

	cases := []struct {
		name   string
		got    []string
		errIdx int
	}{
		{"write corrupt char", writeArgs(corruptLabel), 10},
		{"write corrupt joined labels", writeArgs(multiA, multiB), 10},
		{"write base64 contamination", writeArgs(b64Label), 4},
		{"write hyphen mutation", writeArgs(hyphenLabel), 4},
		{"exchange corrupt char", exchangeArgs(4, corruptLabel), 10},
		{"exchange base64 contamination", exchangeArgs(5, b64Label), 4},
	}
	for _, tc := range cases {
		want := fmt.Sprintf("ERR illegal base32 data at input byte %d", tc.errIdx)
		got := s.proxyAgentWriteOrExchange(t, tc.name, tc.got, now)
		if len(got) == 0 || got[0] != want {
			t.Fatalf("%s response=%v, want %q", tc.name, got, want)
		}
		if !strings.Contains(got[0], "illegal base32 data at input byte ") {
			t.Fatalf("%s lost the base32 fingerprint: %q", tc.name, got[0])
		}
	}

	// Case randomization (RFC 5452 0x20, up-casing caches) must NOT hit
	// the base32 error path: a mixed-case label of valid alphabet decodes
	// and fails later at AEAD open — the "ERR open" proof that decoding
	// succeeded.
	for _, label := range []string{"AaAaAaAa", "AAAAAAAA", "aaaaaaaa"} {
		got := s.proxyAgentWrite(writeArgs(label), now)
		if len(got) == 0 || got[0] != "ERR open" {
			t.Fatalf("mixed-case label %q response=%v, want \"ERR open\"", label, got)
		}
	}

	// Truncated data labels are NOT a base32 error (Go's NoPadding
	// decoders accept short tails): the shortened plaintext fails at
	// AEAD open instead. Pinned so the error taxonomy stays honest.
	got := s.proxyAgentWrite(writeArgs("aaaaaaaaaaaaaaa"), now) // 15 chars: short tail
	if len(got) == 0 || got[0] != "ERR open" {
		t.Fatalf("truncated-label response=%v, want \"ERR open\"", got)
	}
}

// proxyAgentWriteOrExchange routes to the awrite or axchg handler based
// on the arg shape (the axchg form carries the read nonce before the smac).
func (s *Server) proxyAgentWriteOrExchange(t *testing.T, name string, args []string, now time.Time) []string {
	t.Helper()
	if strings.Contains(name, "exchange") {
		return s.proxyAgentExchange(args, now, nil)
	}
	return s.proxyAgentWrite(args, now)
}

// TestB32DecodeAnyUsedByProxyHandlersIsCaseTolerant double-checks the
// invariant the handlers above depend on: the shared decoder absorbs
// 0x20 randomization while keeping corruption indices exact.
func TestB32DecodeAnyUsedByProxyHandlersIsCaseTolerant(t *testing.T) {
	lower := dnshelpers.B32LowerNoPad.EncodeToString([]byte("handler-invariant"))
	upper := strings.ToUpper(lower)
	mixed := upper[:len(upper)/2] + lower[len(upper)/2:]
	for _, variant := range []string{lower, upper, mixed} {
		if _, err := dnshelpers.B32DecodeAny(variant); err != nil {
			t.Fatalf("variant %q failed: %v", variant, err)
		}
	}
}
