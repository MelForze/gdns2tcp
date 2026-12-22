package proxy

import (
	"bytes"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

// TestStreamDictCRCRace hammers a per-stream-dictionary compressor with
// concurrent Encode/Decode calls (the A5 codec that emits 0x03 frames) and
// asserts every round-trip returns byte-exact content. On the live rig a
// ~1-in-30 occurrence of "CRC check failed" from the zstd decoder was traced
// to flag=0x03 (flagStreamDict) chunks; this test reproduces that risk
// in-process where it can be bisected deterministically.
func TestStreamDictCRCRace(t *testing.T) {
	// Synthetic schema-flavored payload so BuildStreamDict actually trains
	// a stream dictionary (uniform random data is skipped as not worth it).
	var sample []byte
	for i := 0; len(sample) < StreamDictWarmup; i++ {
		sample = append(sample, []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(i)*2654435761, i, i%97))...)
	}
	dict := BuildStreamDict(sample)
	if dict == nil {
		t.Skip("BuildStreamDict declined this synthetic sample (not worth shipping)")
	}
	c, err := NewCompressorWithDict(dict)
	if err != nil {
		t.Fatalf("NewCompressorWithDict: %v", err)
	}
	defer c.Close()
	c.SetStreamEmission(true)

	const workers = 512
	const iters = 200

	payloads := make([][]byte, workers)
	rng := rand.New(rand.NewSource(42))
	for i := range payloads {
		n := 8 + rng.Intn(256)
		p := make([]byte, n)
		rng.Read(p)
		// Bias toward the dictionary's domain so 0x03 emission actually fires.
		copy(p, []byte(`{"id":"`))
		payloads[i] = p
	}

	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				src := payloads[w]
				enc := c.Encode(src)
				dec, derr := c.Decode(enc)
				if derr != nil {
					t.Errorf("worker %d op %d: Decode failed: %v (frame flag %#x len=%d)", w, i, derr, enc[0], len(enc))
					return
				}
				if !bytes.Equal(src, dec) {
					t.Errorf("worker %d op %d: roundtrip mismatch: got %d bytes want %d bytes (frame flag %#x)", w, i, len(dec), len(src), enc[0])
					return
				}
			}
		}(w)
	}
	wg.Wait()
	t.Logf("run finished: %d workers x %d iters, elapsed=%s", workers, iters, time.Since(start))
}
