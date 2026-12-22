package main

// TestA5SpikePerStreamDict — SCRATCH measurement for the E2/A5 decision:
// does a per-stream zstd dictionary (trained on the first KiBs of the same
// stream, A5) beat the shared static dictionary (A4) in plaintext bytes per
// DNS round once the real compression-aware packer runs over real content?
// Pre-registered gate (UPGRADE.md §5 E2): +10–20% is a go, <5% is a
// documented no-go. Gated on A5_FIXTURE so the normal suite skips it.
//
// Run:
//
//	A5_FIXTURE=live-a4-json.bin go test ./cmd/gdns2tcp-client-proxy -run TestA5Spike -v
//
// Arms (all pack with the production pickWriteChunkLen at the production
// seal-input budgets 87 = pre-B5 full-cid wire, 95 = B5 slot wire):
//
//	plain     — 0x01/0x00 frames, no dictionary (A4 control arm)
//	static    — 0x02 frames with the embedded shared zdict (A4 as shipped)
//	perstream — 0x02 frames with a dict trained on this stream's warmup
//
// The dict is measured on the stream AFTER the warmup bytes it was trained
// on — the honest post-adaptation density — and the one-time dict wire cost
// is reported separately for amortization over a 2 MB stream.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"

	gproxy "gdns2tcp/internal/proxy"
)

func TestA5SpikePerStreamDict(t *testing.T) {
	path := os.Getenv("A5_FIXTURE")
	if path == "" {
		t.Skip("A5_FIXTURE not set — skipping A5 spike")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	const warmupDefault = 256 << 10 // first 256 KiB train the per-stream dict
	warmup := warmupDefault
	if v := os.Getenv("A5_WARMUP"); v != "" {
		fmt.Sscanf(v, "%d", &warmup)
	}
	if len(data) <= warmup+64<<10 {
		t.Fatalf("fixture %s too small (%d bytes)", path, len(data))
	}
	eval := data[warmup:]

	// Train a per-stream dictionary the same way zdict.bin was trained
	// (zstd --train -r <corpus> --maxdict=8192), corpus = 4 KiB slices of
	// the stream warmup.
	dir := t.TempDir()
	for i := 0; i < warmup/4096; i++ {
		chunk := data[i*4096 : (i+1)*4096]
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%02d.bin", i)), chunk, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dictPath := filepath.Join(dir, "stream.dict")
	if out, err := exec.Command("zstd", "--train", "-r", dir, "--maxdict=8192", "-o", dictPath).CombinedOutput(); err != nil {
		t.Fatalf("zstd --train: %v\n%s", err, out)
	}
	streamDict, err := os.ReadFile(dictPath)
	if err != nil {
		t.Fatal(err)
	}
	static, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	perStream, err := gproxy.NewCompressorWithDict(streamDict)
	if err != nil {
		t.Fatal(err)
	}

	density := func(t *testing.T, c *gproxy.Compressor, dictOn bool, budget int) float64 {
		t.Helper()
		gproxy.EnableDictionaryCompression(dictOn)
		defer gproxy.EnableDictionaryCompression(false)
		rounds := 0
		pos := 0
		hint := 0.0
		for pos < len(eval) {
			l, h := pickWriteChunkLen(c, eval[pos:], budget, hint)
			if l <= 0 {
				t.Fatalf("packer stalled at %d/%d", pos, len(eval))
			}
			chunk := eval[pos : pos+l]
			enc := c.Encode(chunk)
			if len(enc) > budget {
				t.Fatalf("packer overshot budget: len(enc)=%d budget=%d at %d", len(enc), budget, pos)
			}
			dec, err := c.Decode(enc)
			if err != nil || !bytes.Equal(dec, chunk) {
				t.Fatalf("chunk roundtrip broken at %d (len=%d): err=%v equal=%v", pos, l, err, bytes.Equal(dec, chunk))
			}
			hint = h
			pos += l
			rounds++
		}
		return float64(len(eval)) / float64(rounds)
	}

	dictRounds := (len(streamDict) + 86 - 1) / 86 // sent as raw chunks before the first data round
	t.Logf("fixture=%s total=%d warmup=%d eval=%d streamDict=%dB (one-time wire cost ≈%d raw rounds)",
		filepath.Base(path), len(data), warmup, len(eval), len(streamDict), dictRounds)

	stat87 := 0.0
	for _, budget := range []int{87, 95} {
		plain := density(t, static, false, budget)
		stat := density(t, static, true, budget)
		if budget == 87 {
			stat87 = stat
		}
		per := density(t, perStream, true, budget)
		t.Logf("budget=%d  plain=%.1f B/round  static=%.1f  perstream=%dB=%.1f  vs-static=%+.1f%%",
			budget, plain, stat, len(streamDict), per, (per/stat-1)*100)
	}

	// Dict-size sensitivity: the dict must cross the wire once per stream
	// (QNAME budget ~86 raw bytes/slice), so a smaller dict that keeps most
	// of the gain amortizes much faster. Trains/evals at budget 87.
	if os.Getenv("A5_SWEEP") == "" {
		return
	}
	for _, maxDict := range []int{2048, 4096, 8192, 16384} {
		dp := filepath.Join(dir, fmt.Sprintf("d%d.dict", maxDict))
		if out, err := exec.Command("zstd", "--train", "-r", dir, fmt.Sprintf("--maxdict=%d", maxDict), "-o", dp).CombinedOutput(); err != nil {
			t.Fatalf("zstd --train %d: %v\n%s", maxDict, err, out)
		}
		d, err := os.ReadFile(dp)
		if err != nil {
			t.Fatal(err)
		}
		c, err := gproxy.NewCompressorWithDict(d)
		if err != nil {
			t.Fatal(err)
		}
		per := density(t, c, true, 87)
		rounds := (len(d) + 86 - 1) / 86
		t.Logf("sweep maxdict=%d realsize=%dB wire_rounds=%d perstream=%.1f B/round vs-static=%+.1f%%",
			maxDict, len(d), rounds, per, (per/stat87-1)*100)
	}

	// Raw-content dict arm (A5 production path): no zstd CLI, no entropy
	// tables — just the most frequent 8-gram runs of the stream warmup,
	// concatenated. If this keeps most of the trained-dict gain, the agent
	// can build stream dictionaries in pure Go at stream start.
	for _, maxDict := range []int{2048, 4096} {
		raw := gramDict(data[:warmup], 8, maxDict)
		c, err := gproxy.NewCompressorWithDict(raw)
		if err != nil {
			t.Fatal(err)
		}
		// A raw-content dictionary is only usable if it round-trips byte
		// exactly — pin that before quoting any density numbers.
		gproxy.EnableDictionaryCompression(true)
		sample := eval[:4096]
		enc := c.Encode(sample)
		gproxy.EnableDictionaryCompression(false)
		dec, err := c.Decode(enc)
		if err != nil || !bytes.Equal(dec, sample) {
			t.Fatalf("rawdict %dB roundtrip broken: err=%v equal=%v", maxDict, err, bytes.Equal(dec, sample))
		}
		per := density(t, c, true, 87)
		rounds := (len(raw) + 86 - 1) / 86
		t.Logf("rawdict %dB wire_rounds=%d perstream=%.1f B/round vs-static=%+.1f%%",
			len(raw), rounds, per, (per/stat87-1)*100)
	}

	// Rawtail arm: the CONTENT tail of the trained 8 KiB dictionary (zstd
	// dict layout is [entropy tables][samples]), used as a raw dict. This
	// separates "better sample selection" from "entropy tables": if rawtail
	// ≈ trained-full, a pure-Go sample picker captures the win; if it ≈
	// gram-dict, the gain lives in the Huffman/FSE tables.
	if len(streamDict) >= 4096 {
		tail := streamDict[len(streamDict)-2048:]
		c, err := gproxy.NewCompressorWithDict(tail)
		if err != nil {
			t.Fatal(err)
		}
		per := density(t, c, true, 87)
		t.Logf("rawtail 2048B (trained content) perstream=%.1f B/round vs-static=%+.1f%%", per, (per/stat87-1)*100)
	}

	// Scatter arms: plain evenly-spread contiguous windows from the warmup
	// as a raw dict — the cheapest possible pure-Go sample picker, no
	// frequency analysis at all. If scatter ≈ rawtail, E2's production
	// trainer is ~10 lines of Go.
	for _, tc := range []struct{ windows, size int }{{4, 512}, {8, 256}, {16, 128}, {32, 64}} {
		d := scatterDict(data[:warmup], tc.windows, tc.size)
		c, err := gproxy.NewCompressorWithDict(d)
		if err != nil {
			t.Fatal(err)
		}
		per := density(t, c, true, 87)
		rounds := (len(d) + 86 - 1) / 86
		t.Logf("scatter %dx%d = %dB wire_rounds=%d perstream=%.1f B/round vs-static=%+.1f%%",
			tc.windows, tc.size, len(d), rounds, per, (per/stat87-1)*100)
	}
}

// scatterDict slices num contiguous windows of size bytes, evenly spread
// across sample, concatenated. The dumbest possible stream-sample picker.
func scatterDict(sample []byte, num, size int) []byte {
	out := make([]byte, 0, num*size)
	step := max(1, len(sample)/(num+1))
	for i := 0; i < num; i++ {
		off := i * step
		if off+size > len(sample) {
			off = len(sample) - size
		}
		out = append(out, sample[off:off+size]...)
	}
	return out
}

// gramDict builds a raw-content dictionary: the top-n most frequent nontrivial
// n-grams of sample, concatenated in frequency order. Mirrors what a real
// stream-adapted dictionary needs — repeated phrase templates — without any
// entropy-table training.
func gramDict(sample []byte, n, size int) []byte {
	counts := make(map[string]int, len(sample))
	for i := 0; i+n <= len(sample); i++ {
		counts[string(sample[i:i+n])]++
	}
	type gram struct {
		s string
		c int
	}
	gs := make([]gram, 0, len(counts))
	for s, c := range counts {
		if c >= 2 {
			gs = append(gs, gram{s, c})
		}
	}
	sort.Slice(gs, func(i, j int) bool {
		if gs[i].c != gs[j].c {
			return gs[i].c > gs[j].c
		}
		return gs[i].s < gs[j].s
	})
	out := make([]byte, 0, size)
	for _, g := range gs {
		if len(out)+len(g.s) > size {
			break
		}
		out = append(out, g.s...)
	}
	return out
}
