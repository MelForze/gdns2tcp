package proxy

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// compressionAwarePayload is schema-stationary data with varying ids — one
// line is the payload chunk of a reverse SOCKS stream (the A4/A5 stream
// class). Each line is > budget so the packer runs the probe ladder.
func compressionAwarePayload(n int) []byte {
	buf := make([]byte, 0, n)
	var hdr [8]byte
	for i := 0; len(buf) < n-110; i++ {
		binary.BigEndian.PutUint64(hdr[:], uint64(i)*2654435761)
		buf = append(buf, `{"id":"`...)
		const hex = "0123456789abcdef"
		for _, b := range hdr {
			buf = append(buf, hex[b>>4], hex[b&0xf])
		}
		buf = append(buf, `","seq":`...)
		buf = append(buf, '0'+byte(i%10))
		buf = append(buf, `","status":"ok","session":"alive","host":"files.melforze.ru","path":"/a9438f04.bin","ts":"2026-11-29T00:00:00Z"}`...)
		buf = append(buf, '\n')
	}
	return buf[:n]
}

// TestPickWriteChunkLenGrowsPastCap is the A4c win condition on
// compressible data: with an A5-style stream dictionary the packer must
// take MORE plaintext than the raw budget cap while the encoded output
// still fits — leaving budget unused would silently forfeit the gain.
func TestPickWriteChunkLenGrowsPastCap(t *testing.T) {
	const budget = 87
	src := compressionAwarePayload(4000)
	dict := BuildStreamDict(compressionAwarePayload(StreamDictWarmup))
	srcCodec, err := NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	srcCodec.SetStreamEmission(true)
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	take, ratio := PickWriteChunkLen(srcCodec, src, budget, 0)
	if take <= budget-1 {
		t.Fatalf("compressible src: take=%d, want > %d — growth past the cap must pay rent", take, budget-1)
	}
	if ratio <= 1 {
		t.Fatalf("ratioHint=%f, expected fitted compression > 1", ratio)
	}
	if got := len(srcCodec.Encode(src[:take])); got > budget {
		t.Fatalf("encoded chunk %d does not fit budget %d (take=%d)", got, budget, take)
	}
	// With a ratio hint the packer must still land legal and at least as
	// aggressive as cold-bootstrapping.
	take2, _ := PickWriteChunkLen(srcCodec, src, budget, ratio)
	if take2 < take {
		t.Fatalf("hinted take=%d < cold take=%d", take2, take)
	}
	if got := len(srcCodec.Encode(src[:take2])); got > budget {
		t.Fatalf("hinted encoded chunk %d > budget %d", got, budget)
	}
}

// TestPickWriteChunkLenRawPassThrough pins byte-for-byte fallback behavior
// on incompressible data (random bytes): exactly budget-1, the same chunk
// sizes a pre-A4 fixed chunker emitted. A regression here would mean raw
// thumbnails grow their frames past the budget on the wire.
func TestPickWriteChunkLenRawPassThrough(t *testing.T) {
	const budget = 87
	// Normalize the global emission gate: this test is about the un-dict'd
	// raw path.
	EnableDictionaryCompression(false)
	defer EnableDictionaryCompression(false)
	c, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(7))
	src := make([]byte, 4000)
	rng.Read(src)
	take, _ := PickWriteChunkLen(c, src, budget, 0)
	if take != budget-1 {
		t.Fatalf("random src: take=%d, want exactly budget-1=%d", take, budget-1)
	}
	if got := len(c.Encode(src[:take])); got > budget {
		t.Fatalf("raw chunk %d > budget %d (fight; skipped)", take, budget-1)
	}
	// A ratio hint of 1 (raw ceiling) must not push past the cap on raw data.
	want, _ := PickWriteChunkLen(c, src, budget, 1.0)
	if want != budget-1 {
		t.Fatalf("random src with hint=1: take=%d, want %d", want, budget-1)
	}
}

// TestPickWriteChunkLenShortTail pins the trivial path: chunks already
// under the raw cap go through untouched, at any budget.
func TestPickWriteChunkLenShortTail(t *testing.T) {
	c, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	src := compressionAwarePayload(50)
	for _, budget := range []int{87, 128, 7168} {
		take, _ := PickWriteChunkLen(c, src, budget, 0)
		if take != len(src) {
			t.Fatalf("short tail budget=%d: take=%d, want %d", budget, take, len(src))
		}
	}
	if take, _ := PickWriteChunkLen(c, src, 1, 0); take != 0 {
		t.Fatalf("degenerate budget=1: take=%d, want 0", take)
	}
}
