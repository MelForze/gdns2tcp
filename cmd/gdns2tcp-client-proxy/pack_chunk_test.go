package main

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	gproxy "gdns2tcp/internal/proxy"
)

// pickWriteChunkLen is the piece that turns A4 dictionary frames into
// throughput: it packs MORE plaintext into a single QNAME when the compressor
// shrank it, and degrades to the exact pre-A4 budget when it cannot. These
// tests pin both halves plus the hard contract — the encoded result always
// fits the seal-input budget the QNAME space allows.

const testPackBudget = 88 // ≈ what maxWritePlaintextBytes yields for a short domain

func compressibleSrc() []byte {
	var sb strings.Builder
	for i := 0; sb.Len() < 8000; i++ {
		sb.WriteString(`{"id":"0123456789abcdef","seq":`)
		sb.WriteString(strings.Repeat("7", 1+i%3))
		sb.WriteString(`,"status":"ok","session":"alive","payload":"chunk"}`)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

// realisticSrc mimics slog-shaped JSON: a fresh random hex id per line, so
// compression can only come from the shared structural tokens — the entropy
// floor stays. PickWriteChunkLen must still creep toward the true max fit.
func realisticSrc() []byte {
	var sb strings.Builder
	for i := 0; sb.Len() < 8000; i++ {
		var id [8]byte
		_, _ = rand.Read(id[:])
		sb.WriteString(`{"id":"`)
		sb.WriteString(strings.ToUpper(strings.ReplaceAll(
			bytesToHex(id[:]), "a", "b")))
		sb.WriteString(`","seq":`)
		sb.WriteString(strings.Repeat("3", 1+i%2))
		sb.WriteString(`,"status":"ok","session":"alive","payload":"chunk-`)
		sb.WriteString(strings.Repeat("5", i%4))
		sb.WriteString(`"}`)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

func bytesToHex(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, hexdigits[x>>4], hexdigits[x&0xf])
	}
	return string(out)
}

func TestPickWriteChunkLenPacksCompressibleText(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)

	src := compressibleSrc()
	l, ratio := pickWriteChunkLen(c, src, testPackBudget, 0)
	if l <= testPackBudget-1 {
		t.Fatalf("packing did not expand capacity: L=%d budget=%d", l, testPackBudget)
	}
	enc := c.Encode(src[:l])
	if len(enc) > testPackBudget {
		t.Fatalf("packed chunk overflows seal budget: %d > %d", len(enc), testPackBudget)
	}
	roundtrip, err := c.Decode(enc)
	if err != nil || !bytes.Equal(roundtrip, src[:l]) {
		t.Fatalf("packed roundtrip broken: err=%v", err)
	}
	if ratio <= 1 {
		t.Fatalf("ratio hint must exceed 1 on compressible text, got %.2f", ratio)
	}
	t.Logf("budget=%dB packed plaintext=%dB -> encoded=%dB ratio=%.2f", testPackBudget, l, len(enc), ratio)
}

func TestPickWriteChunkLenFallsBackOnRandomBytes(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)

	src := make([]byte, 4000)
	_, _ = rand.Read(src)
	l, ratio := pickWriteChunkLen(c, src, testPackBudget, 0)
	if l != testPackBudget-1 {
		t.Fatalf("random payload should degrade to budget-1=%d, got %d", testPackBudget-1, l)
	}
	enc := c.Encode(src[:l])
	if len(enc) > testPackBudget {
		t.Fatalf("degraded chunk overflows seal budget: %d > %d", len(enc), testPackBudget)
	}
	roundtrip, err := c.Decode(enc)
	if err != nil || !bytes.Equal(roundtrip, src[:l]) {
		t.Fatalf("degraded roundtrip broken: err=%v", err)
	}
	// The hint must not drift upward on incompressible streams either.
	if got, _ := pickWriteChunkLen(c, src, testPackBudget, ratio); got != testPackBudget-1 {
		t.Fatalf("ratio drift on random stream: got %d", got)
	}
	// Even a stale high hint (mixed stream after a text phase) must land back
	// on the legacy budget via the ladder, never overflow.
	if got, _ := pickWriteChunkLen(c, src, testPackBudget, 4.0); got != testPackBudget-1 {
		t.Fatalf("stale hint broke the fallback: got %d", got)
	}
}

func TestPickWriteChunkLenCreepsTowardTrueMaxFit(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)

	// High-entropy-per-line JSON: the dict only sings on the shared tokens,
	// so the max fit sits a modest distance above the legacy budget — but
	// the packer must FIND it (the first probe lands near the legacy budget;
	// the headroom re-probe is what creeps upward).
	src := realisticSrc()
	l, ratio := pickWriteChunkLen(c, src, testPackBudget, 0)
	if l <= testPackBudget-1 {
		t.Fatalf("expected modest packing on high-entropy JSON: L=%d", l)
	}
	enc := c.Encode(src[:l])
	if len(enc) > testPackBudget {
		t.Fatalf("creep overflow: %d > %d", len(enc), testPackBudget)
	}
	// The fit must be close to the budget (a badly undershot packer leaves
	// >=8 bytes of the QNAME unused forever).
	if len(enc) < testPackBudget-8 {
		t.Fatalf("packer undershot the fit: enc=%d budget=%d (L=%d ratio=%.2f)", len(enc), testPackBudget, l, ratio)
	}
	roundtrip, err := c.Decode(enc)
	if err != nil || !bytes.Equal(roundtrip, src[:l]) {
		t.Fatalf("creep roundtrip broken: err=%v", err)
	}
	t.Logf("high-entropy JSON: L=%d -> enc=%d (budget %dB, ratio %.2f)", l, len(enc), testPackBudget, ratio)
}

func TestPickWriteChunkLenShortBufferReturnedWhole(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("hi")
	if got, _ := pickWriteChunkLen(c, src, testPackBudget, 0); got != len(src) {
		t.Fatalf("short buffer must pass whole: got %d want %d", got, len(src))
	}
	// Interactive-sized input larger than the no-compression budget but
	// under the packing guess must never come back empty.
	if got, _ := pickWriteChunkLen(c, make([]byte, 200), testPackBudget, 0); got < 1 {
		t.Fatalf("packer returned empty chunk for 200B input")
	}
}

func TestPickWriteChunkLenGateOffMatchesOldBudget(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	gproxy.EnableDictionaryCompression(false)
	// Random stream with the gate closed: plain zstd cannot squeeze an 88B
	// chunk, so the packer must land on exactly the old fixed budget.
	src := make([]byte, 4000)
	_, _ = rand.Read(src)
	l, _ := pickWriteChunkLen(c, src, testPackBudget, 0)
	if l != testPackBudget-1 {
		t.Fatalf("gate-off packing fell off the legacy budget: %d", l)
	}
	enc := c.Encode(src[:l])
	if len(enc) > testPackBudget {
		t.Fatalf("gate-off chunk overflows seal budget: %d > %d", len(enc), testPackBudget)
	}
	roundtrip, err := c.Decode(enc)
	if err != nil || !bytes.Equal(roundtrip, src[:l]) {
		t.Fatalf("gate-off roundtrip broken: err=%v", err)
	}
}
