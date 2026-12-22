package proxy

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// A4: with the dictionary gate open, protocol-shaped chunks must compress
// far below the plain per-chunk form (whose ~12-byte frame header eats the
// win on an 85-byte chunk), while random payloads still pass through as raw
// so the frame never grows. Rollback story: Decode understands all three
// flags regardless of the gate — the encoder alone decides.
func TestDictionaryCompressionSqueezesProtocolChunks(t *testing.T) {
	c, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	chunk := []byte(`{"id":"0123456789abcdef","status":"ok","session":"alive","note":"roundtrip"}`)

	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	encoded := c.Encode(chunk)
	if encoded[0] != flagZstdDict {
		t.Fatalf("expected dictionary frame %#x, got %#x (%d bytes)", flagZstdDict, encoded[0], len(encoded))
	}
	if len(encoded) >= len(chunk) {
		t.Fatalf("dictionary frame grew the chunk: %d >= %d", len(encoded), len(chunk))
	}
	decoded, err := c.Decode(encoded)
	if err != nil || !bytes.Equal(decoded, chunk) {
		t.Fatalf("dictionary roundtrip broken: err=%v got=%q", err, decoded)
	}
	plain := append([]byte{flagRaw}, chunk...)
	if len(encoded) <= len(chunk) {
		t.Logf("chunk=%dB raw=%dB dictframe=%dB", len(chunk), len(plain), len(encoded))
	}
}

// Re-encoded output for incompressible random input must stay raw (0x00)
// whatever the gate says — never shrinking below an honest framing cost.
func TestDictionaryCompressionPassesThroughRandomBytes(t *testing.T) {
	c, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	rnd := make([]byte, 90)
	_, _ = rand.Read(rnd)

	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	encoded := c.Encode(rnd)
	if encoded[0] != flagRaw {
		t.Fatalf("random payload should pass through as %#x, got %#x", flagRaw, encoded[0])
	}
	decoded, err := c.Decode(encoded)
	if err != nil || !bytes.Equal(decoded, rnd) {
		t.Fatalf("raw roundtrip broken: err=%v", err)
	}
}

// Mixed-fleet safety: a decoder must accept all frames (0x00/0x01/0x02) even
// when its own emitter gate is closed — that is what makes an incremental
// rollout (server first, agent later, or the reverse) safe.
func TestDecoderAcceptsAllFramesWithGateClosed(t *testing.T) {
	c, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	chunk := []byte(`{"id":"0123456789abcdef","status":"ok","session":"alive"}`)

	// Produce a dict frame while the gate is briefly open...
	EnableDictionaryCompression(true)
	dictFrame := append([]byte(nil), c.Encode(chunk)...)
	EnableDictionaryCompression(false)
	defer EnableDictionaryCompression(false)

	if dictFrame[0] != flagZstdDict {
		t.Fatalf("expected a dict frame to test with, got %#x", dictFrame[0])
	}
	if got, err := c.Decode(dictFrame); err != nil || !bytes.Equal(got, chunk) {
		t.Fatalf("gate-closed decode of dict frame failed: err=%v got=%q", err, got)
	}
	// And plain/raw frames keep working as always.
	rawish := c.Encode(chunk)
	if got, err := c.Decode(rawish); err != nil || !bytes.Equal(got, chunk) {
		t.Fatalf("gate-closed decode of plain frame failed: err=%v", err)
	}
}
