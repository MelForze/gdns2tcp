package proxy

import (
	"bytes"
	"encoding/base32"
	"strings"
	"testing"
)

// encodeRawForTest mirrors EncodeTarget's encoding path (lowercase std base32,
// no padding, split at 63 chars) without its input validation, so negative
// tests can feed DecodeTarget raw shapes EncodeTarget would never produce
// ("host:", "host:abc", port 0/70000).
func encodeRawForTest(raw string) []string {
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(raw)))
	var labels []string
	for i := 0; i < len(enc); i += 63 {
		end := i + 63
		if end > len(enc) {
			end = len(enc)
		}
		labels = append(labels, enc[i:end])
	}
	return labels
}

// Core tunnel primitives (cid/slot validation, target encode/decode/parse,
// session AEAD, chunk seal/open) had no direct unit tests in this package --
// they were only exercised indirectly through external e2e/fuzz harnesses.
// Every boundary and documented invariant is pinned here directly, especially
// the security-relevant ones: labels must be strictly lowercase-hex (a gate
// used to reject malformed query labels before touching shared state), and a
// tampered ciphertext must NEVER decrypt, since callers are told to drop
// rather than partially apply a failed chunk.

func TestNewCIDIsAlwaysValidCID(t *testing.T) {
	for i := 0; i < 32; i++ {
		cid, err := NewCID()
		if err != nil {
			t.Fatal(err)
		}
		if !ValidCID(cid) {
			t.Fatalf("NewCID produced a cid ValidCID rejects: %q", cid)
		}
		if len(cid) != 16 {
			t.Fatalf("cid length drift: %q", cid)
		}
	}
}

func TestValidCIDRejectsMalformed(t *testing.T) {
	for _, bad := range []string{
		"",                  // empty
		"0123456789abcde",   // 15 chars
		"0123456789abcdef0", // 17 chars
		"0123456789ABCDEF",  // uppercase must be rejected (gate is strict)
		"0123456789abcdeg",  // 'g' is not hex
		"0123456789abcde-",  // punctuation
	} {
		if ValidCID(bad) {
			t.Fatalf("ValidCID(%q) should be false", bad)
		}
	}
	if !ValidCID("0123456789abcdef") {
		t.Fatal("known-good cid rejected")
	}
}

func TestValidWireSlotAndTunnelLabel(t *testing.T) {
	if !ValidWireSlot("0a1") || !ValidWireSlot("234") {
		t.Fatal("known-good slot labels rejected")
	}
	for _, bad := range []string{"", "0a", "0a12", "0A1", "0g1", "0-1"} {
		if ValidWireSlot(bad) {
			t.Fatalf("ValidWireSlot(%q) should be false", bad)
		}
	}
	// A 16-char cid is not a slot, and vice versa, but ValidTunnelLabel
	// accepts both shapes.
	if !ValidTunnelLabel("0123456789abcdef") || !ValidTunnelLabel("0a1") {
		t.Fatal("ValidTunnelLabel must accept both wire shapes")
	}
	if ValidTunnelLabel("nope") {
		t.Fatal("ValidTunnelLabel must reject unknown shapes")
	}
}

func TestEncodeDecodeTargetRoundtrip(t *testing.T) {
	labels, err := EncodeTarget("example.com", 8080)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range labels {
		if len(l) > 63 {
			t.Fatalf("label exceeds DNS 63-char limit: %q (%d)", l, len(l))
		}
		if strings.ToLower(l) != l {
			t.Fatalf("label not lowercase: %q", l)
		}
	}
	host, port, err := DecodeTarget(labels)
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 8080 {
		t.Fatalf("roundtrip mismatch: %q %d", host, port)
	}

	// A long host must split into multiple labels but still round-trip.
	long := strings.Repeat("a", 120) + ".example.com"
	labels, err = EncodeTarget(long, 443)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) < 2 {
		t.Fatalf("expected multi-label encoding, got %d", len(labels))
	}
	host, port, err = DecodeTarget(labels)
	if err != nil {
		t.Fatal(err)
	}
	if host != long || port != 443 {
		t.Fatal("long host roundtrip mismatch")
	}
}

func TestEncodeTargetRejectsBadInput(t *testing.T) {
	if _, err := EncodeTarget("", 80); err == nil {
		t.Fatal("empty host must error")
	}
	for _, p := range []int{0, -1, 70000} {
		if _, err := EncodeTarget("h", p); err == nil {
			t.Fatalf("port %d must be rejected", p)
		}
	}
}

func TestDecodeTargetRejectsMalformed(t *testing.T) {
	if _, _, err := DecodeTarget(nil); err == nil {
		t.Fatal("no labels must error")
	}
	if _, _, err := DecodeTarget([]string{"zzzz"}); err == nil {
		t.Fatal("not-base32 input must error")
	}
	// Encoded "nocolon" -> missing separator.
	labels := encodeRawForTest("nocolon")
	if _, _, err := DecodeTarget(labels); err == nil {
		t.Fatal("missing host:port separator must error")
	}
	// Encoded "host:" -> empty port side must error.
	labels = encodeRawForTest("host:")
	if _, _, err := DecodeTarget(labels); err == nil {
		t.Fatal("empty port side must error")
	}
	// Encoded "host:0" and "host:70000" -> out of range.
	for _, raw := range []string{"host:0", "host:70000"} {
		if _, _, err := DecodeTarget(encodeRawForTest(raw)); err == nil {
			t.Fatalf("%q must error", raw)
		}
	}
	// Encoded "host:abc" -> unparsable port.
	if _, _, err := DecodeTarget(encodeRawForTest("host:abc")); err == nil {
		t.Fatal("non-numeric port must error")
	}
}

func TestParseTargetValidAndBoundaries(t *testing.T) {
	host, port, err := ParseTarget("  example.com:8080  ")
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 8080 {
		t.Fatalf("parse mismatch: %q %d", host, port)
	}
	if _, _, err := ParseTarget("example.com:65535"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"",
		"   ",
		"example.com",     // no port
		"example.com:",    // empty port
		":8080",           // empty host
		"example.com:abc", // non-numeric port
		"example.com:0",   // out of range
		"example.com:70000",
		"exam ple.com:80",    // whitespace in host
		"exam\x00ple.com:80", // control byte in host
	} {
		if _, _, err := ParseTarget(bad); err == nil {
			t.Fatalf("ParseTarget(%q) must error", bad)
		}
	}
	// Error budget: over MaxTargetBytes is rejected outright.
	if _, _, err := ParseTarget(strings.Repeat("a", 200) + ":80"); err == nil {
		t.Fatal("oversized target must error")
	}
}

func TestSessionAEADAuthenticates(t *testing.T) {
	if _, err := SessionAEAD("", "0123456789abcdef"); err == nil {
		t.Fatal("empty secret must error")
	}
	if _, err := SessionAEAD("secret", "nope"); err == nil {
		t.Fatal("invalid cid must error")
	}
	a, err := SessionAEAD("secret", "0123456789abcdef")
	if err != nil || a == nil {
		t.Fatalf("valid case failed: %v", err)
	}
}

func TestSealOpenChunkRoundtripAndTamperDetection(t *testing.T) {
	a, err := SessionAEAD("secret", "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("hello tunnel payload")
	ct := SealChunk(a, 1, 7, pt)

	got, err := OpenChunk(a, 1, 7, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}

	// Determinism the caller relies on for safe retries: same plaintext,
	// direction, seq -> same ciphertext (Seq-retry with the same seq must be
	// byte-identical so the server can dedup it before re-applying).
	ct2 := SealChunk(a, 1, 7, pt)
	if !bytes.Equal(ct, ct2) {
		t.Fatal("SealChunk is not deterministic for identical input")
	}

	// Wrong direction or wrong seq must fail to open (nonce binds both).
	for _, tc := range []struct {
		dir uint32
		seq uint64
	}{{2, 7}, {1, 8}, {0, 7}, {1, 6}} {
		if _, err := OpenChunk(a, tc.dir, tc.seq, ct); err == nil {
			t.Fatalf("opened with wrong nonce (dir=%d seq=%d)", tc.dir, tc.seq)
		}
	}

	// Any tampered byte must fail authentication cleanly (never partial).
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, err := OpenChunk(a, 1, 7, tampered); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	if _, err := OpenChunk(a, 1, 7, ct[:len(ct)-1]); err == nil {
		t.Fatal("truncated ciphertext decrypted")
	}
}

func TestSealChunkToMatchesSealChunk(t *testing.T) {
	a, err := SessionAEAD("secret", "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("pooled buffer path")
	want := SealChunk(a, 3, 11, pt)

	dst := make([]byte, 0, len(pt)+a.Overhead())
	got := SealChunkTo(dst, a, 3, 11, pt)
	if !bytes.Equal(got, want) {
		t.Fatal("SealChunkTo with exact-capacity dst must byte-match SealChunk")
	}
	// Open must also work through the pooled-destination variant.
	out, err := OpenChunkTo(make([]byte, 0, len(pt)), a, 3, 11, got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, pt) {
		t.Fatalf("OpenChunkTo mismatch: %q", out)
	}
}
