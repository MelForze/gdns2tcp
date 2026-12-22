package dnshelpers

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// illegalBase32Fingerprint is the exact stdlib error fingerprint reported
// in production logs (the server relays it verbatim as "ERR illegal base32
// data at input byte N" and the agent wraps it as "decode target: ...").
// Kept as a constant so a Go stdlib wording change is caught here first.
const illegalBase32Fingerprint = "illegal base32 data at input byte "

// assertIllegalBase32 fails unless err is the stdlib base32 corruption
// error pointing at exactly wantIdx. This is the diagnostic the user sees
// in logs — the byte index is what tells apart encoding skew (N = first
// '+', '/', '='), middlebox mutation (N = mutated char) and other causes.
func assertIllegalBase32(t *testing.T, err error, wantIdx int) {
	t.Helper()
	var corrupt base32.CorruptInputError
	if !errors.As(err, &corrupt) {
		t.Fatalf("want base32.CorruptInputError, got %T: %v", err, err)
	}
	if int(corrupt) != wantIdx {
		t.Fatalf("corrupt index = %d, want %d (err %v)", int(corrupt), wantIdx, err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("%s%d", illegalBase32Fingerprint, wantIdx)) {
		t.Fatalf("error fingerprint %q lost; got %q", illegalBase32Fingerprint, err)
	}
}

// TestB32DecodeAnyIllegalCharIndexIsExact pins the error vector users see
// in logs: an invalid alphabet character fails at its exact position,
// regardless of the case-folding branch the input takes.
func TestB32DecodeAnyIllegalCharIndexIsExact(t *testing.T) {
	payload := []byte("01234567890123456789012345678901234567")
	lower := B32LowerNoPad.EncodeToString(payload)

	// Each mutation character here is invisible to DNS but illegal in
	// the RFC 4648 base32 alphabet: '+' '/' '=' from base64 payloads,
	// '-' from IDN/punycode or base64url, '_' from base64url, and the
	// decimal digits 0/1/8/9 excluded from the 234567 digit set.
	for _, mut := range []string{"+", "/", "=", "-", "_", "0", "1", "8", "9"} {
		for _, pos := range []int{0, 1, 13} {
			input := lower[:pos] + mut + lower[pos+1:]
			_, err := B32DecodeAny(input)
			if err == nil {
				t.Fatalf("mut %q at %d decoded without error", mut, pos)
			}
			assertIllegalBase32(t, err, pos)
		}
	}
}

// TestB32DecodeAnyMixedCaseStillExactOnCorruption: case folding (0x20
// anti-spoofing randomization) must not shift the reported byte index.
func TestB32DecodeAnyMixedCaseStillExactOnCorruption(t *testing.T) {
	payload := []byte{7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3, 2}
	lower := B32LowerNoPad.EncodeToString(payload)
	upper := strings.ToUpper(lower)
	mixed := upper[:len(upper)/2] + lower[len(upper)/2:]
	input := mixed[:9] + "-" + mixed[10:]
	_, err := B32DecodeAny(input)
	assertIllegalBase32(t, err, 9)
}

// TestB32DecodeAnyBase64ContaminationSignature documents the version-skew
// failure mode: a peer sending base64 (or base64url) payloads into a
// base32-valued field errors at the FIRST base64-only character. The
// index pattern (sparse, payload-dependent) is what distinguishes skew
// from transport corruption in logs.
func TestB32DecodeAnyBase64ContaminationSignature(t *testing.T) {
	plain := []byte{0xFB, 0xFF, 0xBF, 0xFF, 0xFE, 0x00, 0x01, 0xF0}
	b64 := base64StdEncoding(plain) // guaranteed to contain '+' and/or '/'
	if !strings.ContainsAny(b64, "+/=") {
		t.Fatalf("test fixture %q lacks base64-only characters", b64)
	}
	_, err := B32DecodeAny(b64)
	if err == nil {
		t.Fatal("base64 payload decoded as base32 without error")
	}
	idx := firstIllegalIndex(b64)
	assertIllegalBase32(t, err, idx)
}

// TestB32DecodeAnyTruncationIsSilent pins stdlib semantics we rely on:
// cutting the tail of a NoPadding base32 string is NOT a decode error —
// it silently yields a shorter plaintext. Truncation therefore surfaces
// downstream ("ERR open", host:port separator errors), never as
// "illegal base32 data". If a Go upgrade changes this, we want to know.
func TestB32DecodeAnyTruncationIsSilent(t *testing.T) {
	payload := []byte("01234567890123456789012345678901234567")
	lower := B32LowerNoPad.EncodeToString(payload)
	for _, tail := range []int{1, 2, 3, 4, 5, 6, 7} {
		cut := lower[:len(lower)-tail]
		got, err := B32DecodeAny(cut)
		if err != nil {
			t.Fatalf("tail cut %d unexpectedly errored: %v", tail, err)
		}
		if len(got) > len(payload) {
			t.Fatalf("tail cut %d decoded longer than input", tail)
		}
		if string(got) != string(payload[:len(got)]) {
			t.Fatalf("tail cut %d did not decode to a payload prefix", tail)
		}
	}
}

// base64StdEncoding mirrors internal/codec's alphabet without importing it
// (keeps this package dependency-free).
func base64StdEncoding(data []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, (len(data)+2)/3*4)
	for i := 0; i < len(data); i += 3 {
		var block uint32
		n := 0
		for j := i; j < i+3 && j < len(data); j++ {
			block = block<<8 | uint32(data[j])
			n++
		}
		block <<= (3 - n) * 8
		for k := 0; k < 4; k++ {
			if n == 3 || k <= n {
				out = append(out, alphabet[(block>>(18-6*k))&0x3F])
			} else {
				out = append(out, '=')
			}
		}
	}
	return string(out)
}

// firstIllegalIndex returns the index of the first character outside the
// lowercase RFC 4648 base32 alphabet (the index the decoder reports).
func firstIllegalIndex(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		inAlphabet := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')
		if !inAlphabet {
			return i
		}
	}
	return -1
}
