package proxy

import (
	"bytes"
	"fmt"
	"testing"
)

// TestStreamDictSmallChunkCRC pinpoints the live-rig failure signature: the
// two "CRC check failed" cases captured so far were BOTH tiny chunks on a
// raw-content stream dictionary (pt-len=49 and 53 bytes). The compressed form
// only ever emits a 0x03 (flagStreamDict) frame when dictionary compression
// actually SHRINKS the input, so the probe payload must be dictionary-shaped
// content (schema-flavored JSON rows, like the fixture the domain actually
// carries) rather than incompressible random bytes. Brute-force exact short
// lengths through the real A5 codec's Encode/Decode pair and require a
// byte-exact round-trip every time.
func TestStreamDictSmallChunkCRC(t *testing.T) {
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)
	var sample []byte
	for i := 0; len(sample) < StreamDictWarmup; i++ {
		sample = append(sample, []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(i)*2654435761, i, i%97))...)
	}
	dict := BuildStreamDict(sample)
	if dict == nil {
		t.Skip("BuildStreamDict declined this synthetic sample")
	}
	c, err := NewCompressorWithDict(dict)
	if err != nil {
		t.Fatalf("NewCompressorWithDict: %v", err)
	}
	defer c.Close()
	c.SetStreamEmission(true)

	failures := 0
	frameKinds := map[byte]int{}
	for n := 1; n <= 128; n++ {
		for trial := 0; trial < 400; trial++ {
			row := fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(trial+n)*2654435761, trial, trial%97)
			src := make([]byte, n)
			copy(src, row)
			enc := c.Encode(src)
			if enc[0] == flagStreamDict {
				frameKinds[flagStreamDict]++
			}
			dec, derr := c.Decode(enc)
			if derr != nil {
				t.Logf("len=%d trial=%d: Decode failed: %v (flag %#x, enc-len=%d)", n, trial, derr, enc[0], len(enc))
				failures++
				if failures > 8 {
					t.Fatalf("too many failures, see log")
				}
				continue
			}
			if !bytes.Equal(src, dec) {
				t.Logf("len=%d trial=%d: roundtrip MISMATCH (flag %#x)", n, trial, enc[0])
				failures++
				if failures > 8 {
					t.Fatalf("too many failures, see log")
				}
			}
		}
	}
	t.Logf("frame-kind counts: %#v", frameKinds)
	if failures > 0 {
		t.Fatalf("TestStreamDictSmallChunkCRC found %d failures", failures)
	}
}
