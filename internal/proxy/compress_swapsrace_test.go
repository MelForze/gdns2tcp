package proxy

import (
	"bytes"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestStreamDictCodecSwapRace reproduces the exact structural clue from the
// live rig: all four "CRC check failed" events so far clustered at write
// sequence numbers 676-714, right at the boundary where the per-stream
// dictionary codec swap (ts.codec.Store + SetStreamEmission) fires mid-stream
// while dozens of concurrent workers hold in-flight Encode/Decode work.
// This test hammers Encode/Decode round-trips on a shared codec handle while
// a concurrent goroutine swaps in a freshly built codec (same stress shape as
// maybeShipStreamDict firing mid-transfer), asserting every round-trip either
// decodes byte-exact or fails loudly.
func TestStreamDictCodecSwapRace(t *testing.T) {
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	buildCodec := func(seed int) *Compressor {
		var sample []byte
		for i := 0; len(sample) < StreamDictWarmup; i++ {
			sample = append(sample, []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(i+seed)*2654435761, i, i%97))...)
		}
		dict := BuildStreamDict(sample)
		if dict == nil {
			t.Skip("BuildStreamDict declined this synthetic sample")
		}
		c, err := NewCompressorWithDict(dict)
		if err != nil {
			t.Fatalf("NewCompressorWithDict: %v", err)
		}
		c.SetStreamEmission(true)
		return c
	}

	type handle struct{ c *Compressor }
	var current atomic.Pointer[handle]
	current.Store(&handle{c: buildCodec(1)})

	var wg sync.WaitGroup
	stop := make(chan struct{})

	const workers = 512
	const iters = 100
	errCount := 0
	var errMu sync.Mutex
	// NOTE: the swapper goroutine must keep swapping WHILE the workers are
	// running. An earlier revision closed `stop` immediately after spawn,
	// so the swapper usually exited before any traffic — the test passed
	// vacuously. Workers and swapper wait on separate groups; `stop` closes
	// only once every worker is done.
	var swapper sync.WaitGroup
	swapper.Add(1)
	go func() {
		defer swapper.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			current.Store(&handle{c: buildCodec(i + 1000)})
			time.Sleep(time.Microsecond)
		}
	}()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			row := fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(w)*2654435761, w, w%97)
			src := []byte(row)
			for i := 0; i < iters; i++ {
				c := current.Load().c
				enc := c.Encode(src)
				dec, derr := c.Decode(enc)
				if derr != nil || !bytes.Equal(src, dec) {
					errMu.Lock()
					errCount++
					errMu.Unlock()
					t.Logf("worker %d op %d: derr=%v +byte-equal=%v (flag %#x, len=%d)", w, i, derr, bytes.Equal(src, dec), enc[0], len(enc))
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	swapper.Wait()
	if errCount > 0 {
		t.Fatalf("codec-swap race reproduced %d round-trip failures", errCount)
	}
}
