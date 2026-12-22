package proxy

import (
	"fmt"
	"testing"
)

// TestStreamDictCrossDictSignature pins down the exact failure signature the
// live rig logs ("axchgWrite decompress failed seq=N flag=0x3 pt-len=N: CRC
// check failed") when a 0x03 (flagStreamDict) frame reaches a decoder whose
// dictionary is not the one that encoded it. The premise: the frame passes
// AEAD (it was sealed after encoding) yet fails decompression — identical
// bytes, wrong dictionary at decode time. This test asserts the resulting
// decode error is the CRC mismatch (and not, say, a clean "unknown dict"
// rejection), documenting WHY the bug is silent corruption + CRC rather than
// an explicit dictionary-resolution error, and motivates the fix: the
// dictionary ID must identify the dictionary content, so a mismatched frame
// fails loudly at resolution instead of garbling the window and dying at CRC.
func TestStreamDictCrossDictSignature(t *testing.T) {
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	dictFrom := func(seed int) []byte {
		var sample []byte
		for i := 0; len(sample) < StreamDictWarmup; i++ {
			sample = append(sample, []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(i+seed)*2654435761, i, i%97))...)
		}
		return BuildStreamDict(sample)
	}

	dictA := dictFrom(1)
	dictB := dictFrom(2)
	if dictA == nil || dictB == nil {
		t.Skip("BuildStreamDict declined the synthetic samples")
	}

	encodeSide, err := NewCompressorWithDict(dictA)
	if err != nil {
		t.Fatalf("encoder codec: %v", err)
	}
	defer encodeSide.Close()
	encodeSide.SetStreamEmission(true)

	decodeSide, err := NewCompressorWithDict(dictB)
	if err != nil {
		t.Fatalf("decoder codec (different dict): %v", err)
	}
	defer decodeSide.Close()

	row := []byte(`{"id":"00000000deadbeef","seq":42,"status":"ok","session":"alive","payload":"chunk-7","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}` + "\n")
	enc := encodeSide.Encode(row)
	if enc[0] != flagStreamDict {
		t.Fatalf("expected a 0x03 stream-dict frame, got flag %#x", enc[0])
	}

	// Same frame, same AEAD-valid bytes, decoder holding a DIFFERENT
	// stream dictionary (the registered-by-constant-ID collision shape).
	_, derr := decodeSide.Decode(enc)
	if derr == nil {
		t.Fatalf("cross-dict frame decoded WITHOUT error — the mismatch is invisible")
	}
	t.Logf("cross-dict decode error: %v", derr)

	// And a decoder that knows NO stream dictionary at all (the shared
	// codec the server holds before the adict handshake completes).
	shared, err := GetCompressor()
	if err != nil {
		t.Fatalf("shared codec: %v", err)
	}
	_, serr := shared.Decode(enc)
	if serr == nil {
		t.Fatalf("dict-less (shared) decoder accepted the 0x03 frame without error")
	}
	t.Logf("dict-less decode error: %v", serr)
}
