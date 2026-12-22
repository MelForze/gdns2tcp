package proxy

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// This file pins the shared wire format of the C1 ADDITIONAL-section uplink
// ([u16be len][ciphertext] frames carved into <=254-byte TXT char-strings)
// and fuzzes the receiver: the decoder is the only component of the bundle
// path that parses attacker-controllable bytes, so it must never panic and
// must reject everything that is not an exactly-consumed frame stream.

// roundTrip bundles chunks, asserts the char-string carving limits and gets
// the identical chunk list back.
func roundTrip(t *testing.T, chunks [][]byte) {
	t.Helper()
	parts, err := EncodeExtraUplinkFrames(chunks)
	if err != nil {
		t.Fatalf("EncodeExtraUplinkFrames: %v", err)
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > ExtraUplinkCharStringMax {
			t.Fatalf("part %d has %d bytes, want 1..%d", i, len(p), ExtraUplinkCharStringMax)
		}
	}
	got, err := DecodeExtraUplinkFrames(parts)
	if err != nil {
		t.Fatalf("DecodeExtraUplinkFrames: %v", err)
	}
	if len(got) != len(chunks) {
		t.Fatalf("round-trip chunk count = %d, want %d", len(got), len(chunks))
	}
	for i := range chunks {
		if !bytes.Equal(got[i], chunks[i]) {
			t.Fatalf("chunk %d changed across the round trip: got %x want %x", i, got[i], chunks[i])
		}
	}
	if size := ExtraUplinkFramesSize(chunks); size < len(chunks)*ExtraUplinkFrameLen {
		t.Fatalf("FramesSize=%d under-counts %d chunks", size, len(chunks))
	}
}

func TestExtraUplinkFramesRoundTrip(t *testing.T) {
	one := [][]byte{bytes.Repeat([]byte{0xAB}, 40)}
	roundTrip(t, one)

	// Chunk boundaries must survive arbitrary char-string splits: a frame
	// straddling a 254-byte cut, several of them, and a tail that lands
	// exactly on the cut (and one byte either side of it).
	for _, n := range []int{ExtraUplinkCharStringMax - 3, ExtraUplinkCharStringMax - 2,
		ExtraUplinkCharStringMax - 1, ExtraUplinkCharStringMax, ExtraUplinkCharStringMax + 1,
		2 * ExtraUplinkCharStringMax, 4096 - ExtraUplinkFrameLen} {
		chunks := [][]byte{bytes.Repeat([]byte{byte(n)}, n)}
		roundTrip(t, chunks)
	}

	// A full bundle: varied sizes, distinct content, in order.
	full := make([][]byte, ExtraUplinkMaxChunks)
	total := 0
	for i := range full {
		full[i] = bytes.Repeat([]byte{byte('a' + i)}, 37+i*16)
		total += len(full[i])
	}
	if ExtraUplinkFramesSize(full) > ExtraUplinkMaxRDBytes {
		t.Fatalf("test bundle (%d framed bytes) exceeds the wire cap", ExtraUplinkFramesSize(full))
	}
	roundTrip(t, full)
}

func TestExtraUplinkEncodeRejectsUnsendable(t *testing.T) {
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i)
	}
	cases := []struct {
		name   string
		chunks [][]byte
	}{
		{"empty bundle", nil},
		{"empty chunk", [][]byte{big, {}}},
		{"too many chunks", func() [][]byte {
			out := make([][]byte, ExtraUplinkMaxChunks+1)
			for i := range out {
				out[i] = []byte{byte(i)}
			}
			return out
		}()},
		{"beyond the wire cap", func() [][]byte {
			// 12 chunks x 342 bytes = 4104 framed bytes > 4096.
			out := make([][]byte, ExtraUplinkMaxChunks)
			for i := range out {
				out[i] = make([]byte, 340)
			}
			return out
		}()},
		{"frame length overflow", [][]byte{make([]byte, 0x10000)}},
	}
	for _, tc := range cases {
		if _, err := EncodeExtraUplinkFrames(tc.chunks); err == nil {
			t.Fatalf("%s: EncodeExtraUplinkFrames accepted an unsendable bundle", tc.name)
		}
	}
}

func TestDecodeExtraUplinkFramesRejectsGarbage(t *testing.T) {
	frames := func(b string) [][]byte { return [][]byte{[]byte(b)} }
	cases := []struct {
		name  string
		parts [][]byte
	}{
		{"nil", nil},
		{"empty part", frames("")},
		{"truncated header", frames("\x00")},
		{"truncated frame", frames("\x00\x05abc")},
		{"empty frame", frames("\x00\x00")},
		{"empty frame after a valid one", frames("\x00\x01\x42" + "\x00\x00")},
		{"trailing junk", frames("\x00\x01\x42" + "\xff")},
		{"frame len claims the rest plus one", frames("\x00\x05abcd")},
		// 13 frames of 1 payload byte: past the chunk-count cap.
		{"too many frames", frames(strings.Repeat("\x00\x01\x42", ExtraUplinkMaxChunks+1))},
		// Framed stream split across char-strings must still be rejected
		// when malformed: the split itself must not change acceptance.
		{"split truncated frame", [][]byte{[]byte("\x00\x05ab"), []byte("c")}},
	}
	for _, tc := range cases {
		if got, err := DecodeExtraUplinkFrames(tc.parts); err == nil {
			t.Fatalf("%s: DecodeExtraUplinkFrames accepted garbage, got %d chunks (%x)", tc.name, len(got), got)
		}
	}
}

func TestDecodeExtraUplinkFramesAcceptsSplitFrames(t *testing.T) {
	a := bytes.Repeat([]byte{1}, 100)
	b := bytes.Repeat([]byte{2}, 200)
	c := bytes.Repeat([]byte{3}, 55)
	parts, err := EncodeExtraUplinkFrames([][]byte{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	// Re-cut the already-framed stream into arbitrary char-strings; frame
	// boundaries are recovered by concatenation, not by the cuts.
	reframed := make([][]byte, 0, len(parts))
	var stream []byte
	for _, p := range parts {
		stream = append(stream, p...)
	}
	for len(stream) > 0 {
		n := 13
		if n > len(stream) {
			n = len(stream)
		}
		reframed = append(reframed, stream[:n])
		stream = stream[n:]
	}
	got, err := DecodeExtraUplinkFrames(reframed)
	if err != nil {
		t.Fatalf("decode re-cut stream: %v", err)
	}
	want := [][]byte{a, b, c}
	if len(got) != len(want) {
		t.Fatalf("re-cut stream gave %d chunks, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("re-cut chunk %d mismatch", i)
		}
	}
}

// FuzzDecodeExtraUplinkFrames feeds the bundle parser arbitrary bytes (and
// arbitrary cuts of the framed stream): it must never panic, and a SUCCESS
// must always be a well-formed bundle it can re-encode — the round-trip
// stability is what makes the silent fallback safe (the same parts decode to
// the same chunks on every re-presentation).
func FuzzDecodeExtraUplinkFrames(f *testing.F) {
	seeds := [][][]byte{
		{[]byte("\x00\x01\x42")},
		{[]byte("\x00\x05abcde"), []byte("\x00\x02zz")},
		{[]byte("\x00\x00")},
		{[]byte("\x00\x03ab")},
		{[]byte("")},
		{[]byte("\xff\xff" + strings.Repeat("x", 100))},
	}
	for _, s := range seeds {
		for i := range s {
			f.Add(string(s[i]), i)
		}
	}
	valid, err := EncodeExtraUplinkFrames([][]byte{[]byte("chunk-alpha"), bytes.Repeat([]byte{7}, 300)})
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range valid {
		f.Add(string(p), 0)
	}
	f.Fuzz(func(t *testing.T, data string, cut int) {
		b := []byte(data)
		// Exercise several re-cut presentations of the same bytes so the
		// join path sees splits at every frame offset the seed reaches.
		partitions := [][][]byte{{b}}
		if n := len(b); n > 1 {
			k := cut % n
			if k < 0 {
				k = -k
			}
			partitions = append(partitions, [][]byte{b[:k], b[k:]})
		}
		for _, parts := range partitions {
			chunks, err := DecodeExtraUplinkFrames(parts)
			if err != nil {
				continue
			}
			if len(chunks) == 0 || len(chunks) > ExtraUplinkMaxChunks {
				t.Fatalf("accepted bundle with %d chunks", len(chunks))
			}
			for i, ct := range chunks {
				if len(ct) == 0 {
					t.Fatalf("accepted empty chunk %d", i)
				}
			}
			// Re-encode and get the same chunks back: accepted input is
			// canonical and stable across presentations.
			rep, rerr := EncodeExtraUplinkFrames(chunks)
			if rerr != nil {
				t.Fatalf("accepted bundle %q cannot be re-encoded: %v", data, rerr)
			}
			again, derr := DecodeExtraUplinkFrames(rep)
			if derr != nil {
				t.Fatalf("re-encoded bundle does not decode: %v", derr)
			}
			if fmt.Sprint(again) != fmt.Sprint(chunks) {
				t.Fatalf("round trip unstable for %q", data)
			}
		}
	})
}
