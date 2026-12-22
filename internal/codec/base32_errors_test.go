package codec

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The tests below pin the exact "illegal base32 data at input byte N"
// signatures of DecodeDNSPayload — the user-visible log fingerprint of
// the file-transfer path. N is what readers use to tell encoding skew
// apart from transport corruption; we assert it is preserved exactly.

func assertBase32CorruptAt(t *testing.T, err error, wantIdx int) {
	t.Helper()
	if err == nil {
		t.Fatal("expected decode error")
	}
	var corrupt base32.CorruptInputError
	if !errors.As(err, &corrupt) {
		t.Fatalf("want base32.CorruptInputError, got %T: %v", err, err)
	}
	if int(corrupt) != wantIdx {
		t.Fatalf("corrupt index = %d, want %d (err %v)", int(corrupt), wantIdx, err)
	}
	want := fmt.Sprintf("decode base32 payload: illegal base32 data at input byte %d", wantIdx)
	if err.Error() != want {
		t.Fatalf("wrapped fingerprint mismatch:\n got %q\nwant %q", err.Error(), want)
	}
}

// TestDecodeDNSPayloadBase32IllegalCharIndexIsExact: a corrupt character
// (middlebox mutation, IDN hyphen, base64 skew) fails at its exact byte
// position through the case-folding wrapper.
func TestDecodeDNSPayloadBase32IllegalCharIndexIsExact(t *testing.T) {
	payload := []byte("01234567890123456789")
	encoded, err := EncodeDNSPayload(payload, "base32")
	if err != nil {
		t.Fatal(err)
	}
	encoded = strings.TrimRight(encoded, "=")
	for _, mut := range []string{"+", "-", "_", "0", "1", "8", "9"} {
		for _, pos := range []int{0, 4, 13} {
			input := encoded[:pos] + mut + encoded[pos+1:]
			_, derr := DecodeDNSPayload(input, "base32")
			assertBase32CorruptAt(t, derr, pos)
		}
	}
	// '=' is special in this path (the caller re-pads): it only errors at
	// its own index when it lands outside a legal padding slot (2/4/5/7
	// within an 8-char quantum). Inside a slot it stands for padding and
	// the decoder reports the first later offending char instead.
	for _, pos := range []int{0, 3, 11} {
		input := encoded[:pos] + "=" + encoded[pos+1:]
		_, derr := DecodeDNSPayload(input, "base32")
		assertBase32CorruptAt(t, derr, pos)
	}
}

// TestDecodeDNSPayloadBase32Base64Contamination: a peer that answers with
// a base64 payload in a base32 slot errors at the first base64-only char.
func TestDecodeDNSPayloadBase32Base64Contamination(t *testing.T) {
	plain := []byte{0xFB, 0xFF, 0xBF, 0xFF, 0xFE, 0x00, 0x01, 0xF0}
	b64, err := EncodeDNSPayload(plain, "base64")
	if err != nil {
		t.Fatal(err)
	}
	_, derr := DecodeDNSPayload(b64, "base32")
	if derr == nil {
		t.Fatal("base64 payload decoded as base32 without error")
	}
	idx := -1
	for i := 0; i < len(b64); i++ {
		c := b64[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) {
			idx = i
			break
		}
	}
	assertBase32CorruptAt(t, derr, idx)
}

// TestDecodeDNSPayloadBase32TruncatedChunkTailSplits: this decoder
// re-pads for the caller, so a chunk truncated in transit becomes an
// INVALID padded quantum for tail lengths whose data-count is 1, 3 or 6
// characters — an "illegal base32 data" error at the padding position,
// i.e. exactly at the truncation point. Tails of 2, 4, 5 or 7 decode
// silently to a shorter payload (upstream length/SHA checks must catch
// those). Behavior differs from the NoPadding decoders on purpose.
func TestDecodeDNSPayloadBase32TruncatedChunkTailSplits(t *testing.T) {
	payload := []byte("012345678901234567890123456789")
	encoded, err := EncodeDNSPayload(payload, "base32")
	if err != nil {
		t.Fatal(err)
	}
	encoded = strings.TrimRight(encoded, "=")
	for cut := 1; cut < len(encoded); cut++ {
		input := encoded[:cut]
		got, derr := DecodeDNSPayload(input, "base32")
		switch cut % 8 {
		case 1, 3, 6:
			// Invalid end quantum after re-padding: error points at
			// the first appended '=' = the truncation position.
			assertBase32CorruptAt(t, derr, cut)
		default:
			if derr != nil {
				t.Fatalf("cut=%d (tail %d) unexpectedly errored: %v", cut, cut%8, derr)
			}
			if len(got) >= len(payload) {
				t.Fatalf("cut=%d decoded full-length payload", cut)
			}
		}
	}
}

// TestDecodeDNSPayloadBase32MixedCaseAndPaddedForms: legitimate wire
// variants (0x20 case randomization, padded/unpadded) must all decode.
func TestDecodeDNSPayloadBase32MixedCaseAndPaddedForms(t *testing.T) {
	payload := []byte("payload-case-test")
	encoded, err := EncodeDNSPayload(payload, "base32")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("padded", func(t *testing.T) {
		got, derr := DecodeDNSPayload(encoded, "base32")
		if derr != nil || string(got) != string(payload) {
			t.Fatalf("got %q err %v", got, derr)
		}
	})
	t.Run("unpadded-lower", func(t *testing.T) {
		got, derr := DecodeDNSPayload(strings.ToLower(strings.TrimRight(encoded, "=")), "base32")
		if derr != nil || string(got) != string(payload) {
			t.Fatalf("got %q err %v", got, derr)
		}
	})
	t.Run("mixed-case", func(t *testing.T) {
		raw := strings.TrimRight(encoded, "=")
		mixed := strings.ToUpper(raw[:len(raw)/2]) + strings.ToLower(raw[len(raw)/2:])
		got, derr := DecodeDNSPayload(mixed, "base32")
		if derr != nil || string(got) != string(payload) {
			t.Fatalf("got %q err %v", got, derr)
		}
	})
}
