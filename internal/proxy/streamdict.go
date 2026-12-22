package proxy

import "fmt"

// Per-stream dictionary support (E2/A5). A raw-content dictionary — no zstd
// entropy tables, just representative samples — carries nearly all of the
// dictionary win for schema-stationary streams (JSON, logs, prose): the A5
// spike measured the CONTENT of a zstd --train dictionary used as raw input
// at 298 B/round vs 308-317 B/round trained-with-tables and 93.7 B/round for
// the shared static dictionary. What matters is SAMPLE SELECTION, and an
// evenly-spread scatter of long contiguous windows tracks that: 8x256B over
// the stream warmup lands at 292-314 B/round (JSON fixture), on random data
// it correctly gains nothing and Emit falls back to raw frames.
//
// Wire shape (A5): the agent trains on the first StreamDictWarmup bytes of
// the stream's payload, ships the dictionary in authenticated adict chunks,
// and both peers then emit flagStreamDict (0x03) frames decoded with the
// stream dictionary (see NewCompressorWithDict). Shared-dictionary frames
// (0x02, A4) and raw/plain frames stay valid on the same connection — the
// flag byte selects the coding per chunk, so mixing is safe.
//
// Three coordinated refinements ride on this pipeline (A5 follow-up), each
// individually toggleable through the exported knobs below (default: all ON)
// so live A/B runs can isolate one effect at a time. See the knob block for
// the env overrides the agent honors without a rebuild:
//  1. Adaptive dict selection (StreamDictAdaptiveSelect): before paying the
//     ~2 KiB adict transfer, probe the stream codec against the fallback
//     codec on a small held-out warmup sample and only ship when it wins by
//     StreamDictMinGainPercent.
//  2. Adaptive adict parallelism (AdictAdaptiveParallel): the fragment
//     uploader scales fragments-in-flight with measured RTT (see
//     adictParallelFor in the agent's stream_dict.go).
//  3. Rich sample selection (StreamDictRichSampling): BuildStreamDict covers
//     the warmup evenly AND biases half its windows at the most-repeated
//     regions instead of a pure positional scatter.

// A5 A/B isolation knobs — one per coordinated improvement. Default true =
// new behavior ON. Swap only at startup (env override) or from tests while
// no shipping goroutine is running; live traffic reads them racily if flipped
// mid-stream on purpose (they are plain bools, not atomics, because the
// decision points are per-stream one-shots).
var (
	// StreamDictAdaptiveSelect toggles item (1): the pre-ship compression
	// gate (StreamDictWorthShipping). false = always ship, the pre-gate
	// behavior.
	StreamDictAdaptiveSelect = true
	// AdictAdaptiveParallel toggles item (2): RTT-driven adict fragment
	// concurrency. false = the fixed 8-wide upload, the pre-gate behavior.
	AdictAdaptiveParallel = true
	// StreamDictRichSampling toggles item (3): frequency-biased sample
	// windows in BuildStreamDict. false = the old pure positional scatter.
	StreamDictRichSampling = true
)

const (
	// StreamDictWindows / StreamDictWindowSize define the raw-content
	// scatter: this many contiguous windows, each this many bytes, spread
	// evenly over the stream warmup. Measured sweet spot (A5 spike): the
	// more contiguous the sample, the closer to a trained dictionary;
	// 8x256B keeps the gain at a 2 KiB transferable dictionary (24 wire
	// slices at the raw pass-through ceiling).
	StreamDictWindows    = 8
	StreamDictWindowSize = 256
	// StreamDictLen is the exact size BuildStreamDict returns.
	StreamDictLen = StreamDictWindows * StreamDictWindowSize
	// StreamDictWarmup is how many leading stream bytes the agent samples
	// before shipping the dictionary. 128 KiB keeps short streams (echo,
	// small requests) below the threshold so they never pay the ~24-slice
	// transfer; a 2 MiB bulk stream adapts after its first 6%.
	StreamDictWarmup = 128 << 10
	// StreamDictMaxBytes bounds what the server will reassemble from adict
	// chunks (defense against a peer claiming a huge total).
	StreamDictMaxBytes = 4096

	// StreamDictEvalBytes is the size of the held-out warmup sample item (1)
	// probes with: a few KiB, never the whole warmup, so the gate stays
	// cheap (two Encode passes over ~8 packets) while still being
	// representative.
	StreamDictEvalBytes = 4 << 10
	// StreamDictEvalChunk is the plaintext slice size the gain probe
	// encodes: roughly one production awrite round of plaintext at the
	// typical 87-95 B wire budget on schema-stationary content, so the
	// comparison sees realistic per-frame header amortization.
	StreamDictEvalChunk = 512
	// StreamDictMinGainPercent is the clear margin the stream codec must
	// beat the fallback encoding by before the ~2 KiB (one-time) dictionary
	// transfer is considered worth it.
	StreamDictMinGainPercent = 15

	// streamDictNGram / streamDictGramTabBits shape the repetition counter
	// behind the frequency-biased windows (item 3): grams of 8 bytes hashed
	// into a 2^14-entry counter table. Collisions only blur the heuristic;
	// they cannot break determinism (fixed table, no map iteration).
	streamDictNGram       = 8
	streamDictGramTabBits = 14
	// streamDictFreqStride is the candidate granularity when sliding a
	// frequency window inside its band.
	streamDictFreqStride = 32
)

// StreamDictFingerprint is a stable 64-bit content hash of a dictionary,
// logged by both peers (agent at ship time, server at install time) so a
// live "CRC check failed" can immediately answer THE localization question:
// equal fingerprints = both sides held the same dictionary and the defect is
// deeper (codec/buffers); unequal = the adict reassembly mixed contents.
func StreamDictFingerprint(dict []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for _, b := range dict {
		h ^= uint64(b)
		h *= prime64
	}
	return h
}

// AdictFPLabel is the wire form of a dictionary fingerprint inside an adict
// fragment QNAME: the low 32 bits of StreamDictFingerprint as exactly 8 hex
// chars. Every fragment carries it (label #5 of the adict QNAME, right after
// offset) and the server enforces it as the reassembly's ownership key: the
// first fragment to arrive SETS the expected fingerprint, any later fragment
// disagreeing is a foreign dictionary and aborts the ship. That is what
// makes cross-stream dictionary mixing detectable even when fragments land
// on non-overlapping offsets (no byte is ever overwritten, yet the buffer
// would be a hybrid of two dictionaries). 32 bits are plenty for detecting
// an *accidental* mix — integrity against tampering is carried by the
// per-fragment AEAD seal and session MAC, not by this label.
func AdictFPLabel(dict []byte) string {
	return fmt.Sprintf("%08x", uint32(StreamDictFingerprint(dict)))
}

// DictReassembleInsert folds one authenticated dictionary fragment into the
// reassembly buffer, enforcing the A5 idempotency invariant: a byte once
// COVERED must never change. A retransmitted fragment (same bytes) is
// absorbed silently — that is the "byte-idempotent retransmits" contract.
// A fragment that disagrees with an already-covered byte is the signature
// of two different dictionaries mixing into one buffer (e.g. a late fragment
// of one stream's dictionary delivered after its tunnel label was reused by
// another), and is reported as conflict; the caller must then abort the
// upload with a loud error rather than ship a hybrid dictionary that
// decodes into silently wrong bytes on the other peer.
//
// Returns how many bytes became newly covered and whether any byte
// conflicted.
func DictReassembleInsert(buf, cover []byte, off int, frag []byte) (newly int, conflict bool) {
	if off < 0 || off+len(frag) > len(buf) {
		return 0, true // out of range counts as a hard conflict
	}
	for i, b := range frag {
		idx := off + i
		switch {
		case cover[idx] == 0:
			cover[idx] = 1
			newly++
			buf[idx] = b
		case buf[idx] != b:
			conflict = true
		}
		// else: identical duplicate — absorbed, invariant holds.
	}
	return newly, conflict
}

// BuildStreamDict picks StreamDictLen bytes of raw-content samples from the
// leading warmup of a stream. Deterministic, no training, no external tools —
// safe to run inline in a client goroutine. Returns nil when sample is too
// small to be worth adapting to.
//
// Layout (item 3, StreamDictRichSampling ON — the default): the warmup is cut
// into StreamDictWindows equal bands and one StreamDictWindowSize window is
// taken from each band, so every eighth of the stream is represented exactly
// once and the result is always exactly StreamDictLen bytes. Windows of EVEN
// index are the coverage tier, pinned at the band start (an even positional
// spread over the whole warmup). Windows of ODD index are the frequency
// tier: they slide inside their band to the 256 B window with the largest
// summed 8-gram occurrence count, i.e. biased toward the high-frequency /
// repeated regions (boilerplate lines, repeated headers) that a raw-content
// dictionary compresses with. Ties break at the lowest offset, keeping the
// output byte-identical for identical input.
//
// With StreamDictRichSampling off the legacy positional scatter is produced
// instead (windows at i*(len/(W+1)), see legacyStreamDictSpans).
func BuildStreamDict(sample []byte) []byte {
	spans := streamDictSpans(sample)
	if spans == nil {
		return nil
	}
	out := make([]byte, 0, StreamDictLen)
	for _, sp := range spans {
		out = append(out, sample[sp[0]:sp[1]]...)
	}
	return out
}

// streamDictSpans returns the byte spans the active sample picker selects
// from sample, or nil when sample is too small to adapt to. Shared by
// BuildStreamDict and the item-(1) gain probe (which must evaluate on bytes
// OUTSIDE these spans) so both always agree on what the dictionary saw.
func streamDictSpans(sample []byte) [][2]int {
	if len(sample) < StreamDictLen {
		return nil
	}
	if !StreamDictRichSampling {
		return legacyStreamDictSpans(sample)
	}
	return richStreamDictSpans(sample)
}

// richStreamDictSpans is the item (3) picker: one window per band, even
// bands pinned at the band start (coverage), odd bands at the highest
// frequency-scoring offset within the band (repetition bias). Every window
// lies fully inside its own band — bands are >= StreamDictWindowSize wide
// because len(sample) >= StreamDictLen — so the windows never overlap and
// the output is always exactly StreamDictLen bytes.
func richStreamDictSpans(sample []byte) [][2]int {
	band := len(sample) / StreamDictWindows
	weights := streamDictGramWeights(sample)
	spans := make([][2]int, StreamDictWindows)
	for i := 0; i < StreamDictWindows; i++ {
		base := i * band
		slide := band - StreamDictWindowSize
		off := 0
		if i&1 == 1 {
			// Frequency tier: argmax of summed 8-gram counts over the
			// window, scanned at streamDictFreqStride granularity from the
			// band start; strict-greater keeps the lowest offset on ties.
			best := uint64(0)
			bestOff := 0
			for cand := 0; cand <= slide; cand += streamDictFreqStride {
				score := windowGramScore(weights, base+cand)
				if score > best {
					best, bestOff = score, cand
				}
			}
			off = bestOff
		}
		spans[i] = [2]int{base + off, base + off + StreamDictWindowSize}
	}
	return spans
}

// legacyStreamDictSpans is the pre-item-(3) picker: StreamDictWindows evenly
// spaced windows at i*(len/(W+1)) (floored at one window width). Kept for
// the A/B knob and bit-compatibility with dictionaries shipped before the
// sampling change.
func legacyStreamDictSpans(sample []byte) [][2]int {
	step := len(sample) / (StreamDictWindows + 1)
	if step < StreamDictWindowSize {
		step = StreamDictWindowSize
	}
	spans := make([][2]int, 0, StreamDictWindows)
	for i := 0; i < StreamDictWindows; i++ {
		off := i * step
		if off+StreamDictWindowSize > len(sample) {
			break
		}
		spans = append(spans, [2]int{off, off + StreamDictWindowSize})
	}
	return spans
}

// streamDictGramWeights returns prefix[w] = summed repetition weight of all
// 8-grams starting at positions < w. The weight of a position is how many
// times its 8-byte gram occurs in sample (hashed into a fixed counter table:
// cheap, allocation-light and deterministic). Positions within 8 bytes of
// the end carry weight 0. windowGramScore uses the same indexing.
func streamDictGramWeights(sample []byte) []uint64 {
	const tabMask = 1<<streamDictGramTabBits - 1
	counts := make([]uint32, tabMask+1)
	for i := 0; i+streamDictNGram <= len(sample); i++ {
		counts[streamDictHash(sample[i:i+streamDictNGram])&tabMask]++
	}
	prefix := make([]uint64, len(sample)+1)
	var sum uint64
	for i := 0; i+streamDictNGram <= len(sample); i++ {
		sum += uint64(counts[streamDictHash(sample[i:i+streamDictNGram])&tabMask])
		prefix[i+1] = sum
	}
	// Trailing positions (no full gram) keep the running total so the
	// prefix contract (prefix[w] = sum of weights < w) holds to the end.
	for i := len(sample) - streamDictNGram + 1; i < len(sample); i++ {
		if i >= 0 {
			prefix[i+1] = sum
		}
	}
	return prefix
}

// windowGramScore returns the summed 8-gram repetition weight of the
// StreamDictWindowSize bytes starting at off: how much repeated content this
// candidate window carries. Grams are those fully inside the window
// (positions off .. off+WindowSize-NGram).
func windowGramScore(prefix []uint64, off int) uint64 {
	lo := prefix[off]
	hi := prefix[off+StreamDictWindowSize-streamDictNGram+1]
	return hi - lo
}

// streamDictHash is FNV-1a over the gram bytes — deterministic across runs
// and platforms, unlike any map-iteration-based approach.
func streamDictHash(b []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for _, c := range b {
		h ^= uint64(c)
		h *= prime64
	}
	return h
}

// StreamDictWorthShipping implements item (1): the adaptive ship/no-ship
// decision for one stream. It encodes a small held-out sample of the warmup
// (bytes the dictionary did NOT sample — see streamDictEvalSample) twice:
// with the fallback codec the stream is on today (the shared/plain
// compressor) and with a raw-content stream-dictionary codec, and reports
// true only when the stream codec is smaller by at least
// StreamDictMinGainPercent. Otherwise the caller keeps its current codec and
// the ~2 KiB adict transfer is skipped silently.
//
// Cost is bounded (~StreamDictEvalBytes through each encoder plus one codec
// construction), so it is safe inline on the stream's read path. With
// StreamDictAdaptiveSelect off this always returns true — the pre-gate
// "always ship" behavior.
func StreamDictWorthShipping(warmup, dict []byte) bool {
	if !StreamDictAdaptiveSelect {
		return true
	}
	if len(dict) == 0 {
		return false
	}
	eval := streamDictEvalSample(warmup)
	if len(eval) == 0 {
		// No held-out evidence: refuse to ship on no data.
		return false
	}
	fallback, err := GetCompressor()
	if err != nil {
		// Evaluation is a best-effort gate: if the fallback codec cannot be
		// built, fall back to the pre-gate behavior (ship).
		return true
	}
	stream, err := NewCompressorWithDict(dict)
	if err != nil {
		return false
	}
	defer stream.Close()
	// Emission on: exactly what the stream would use AFTER shipping, and
	// Encode still falls back to raw/plain frames when the dictionary does
	// not help (incompressible data). The fallback codec evaluates with the
	// process-wide A4 dictionary gate as configured — the true "what the
	// stream is doing today" baseline.
	stream.SetStreamEmission(true)

	fallbackBytes, streamBytes := 0, 0
	for off := 0; off < len(eval); off += StreamDictEvalChunk {
		end := off + StreamDictEvalChunk
		if end > len(eval) {
			end = len(eval)
		}
		fallbackBytes += len(fallback.Encode(eval[off:end]))
		streamBytes += len(stream.Encode(eval[off:end]))
	}
	// Ship only on a clear margin: stream <= fallback * (1 - gain/100).
	return streamBytes*100 <= fallbackBytes*(100-StreamDictMinGainPercent)
}

// streamDictEvalSample picks up to StreamDictEvalBytes of warmup bytes the
// picker did NOT feed into the dictionary, spread evenly over the warmup in
// contiguous per-region slices (compression needs locality). Evaluating on
// held-out bytes keeps the probe honest: dictionary windows match THEMSELVES
// perfectly, which would otherwise make any dictionary look like a win.
//
// Degenerate fallback: when the warmup is so small that almost all of it is
// inside dictionary windows (only possible for warmups close to
// StreamDictLen; production ships at StreamDictWarmup = 128 KiB), the probe
// falls back to the trailing StreamDictEvalBytes of the warmup. That sample
// is biased toward shipping (it may contain dict windows) — documented and
// deliberate: evidence is thin there either way, and shipping was the
// unconditional pre-gate behavior.
func streamDictEvalSample(warmup []byte) []byte {
	spans := streamDictSpans(warmup)
	if spans == nil {
		return nil
	}
	type region struct{ lo, hi int }
	var regions []region
	pos := 0
	for _, sp := range spans {
		if sp[0]-pos > 0 {
			regions = append(regions, region{pos, sp[0]})
		}
		if sp[1] > pos {
			pos = sp[1]
		}
	}
	if pos < len(warmup) {
		regions = append(regions, region{pos, len(warmup)})
	}
	free := 0
	for _, r := range regions {
		free += r.hi - r.lo
	}
	if free < StreamDictEvalChunk {
		n := len(warmup)
		if n > StreamDictEvalBytes {
			n = StreamDictEvalBytes
		}
		out := make([]byte, n)
		copy(out, warmup[len(warmup)-n:])
		return out
	}
	// Proportional contiguous quota per free region, capped at
	// StreamDictEvalBytes overall.
	want := free
	if want > StreamDictEvalBytes {
		want = StreamDictEvalBytes
	}
	out := make([]byte, 0, want)
	remaining := want
	for i, r := range regions {
		quota := (r.hi - r.lo) * want / free
		if i == len(regions)-1 {
			quota = remaining // last region absorbs the rounding remainder
		}
		if quota > r.hi-r.lo {
			quota = r.hi - r.lo
		}
		if quota > remaining {
			quota = remaining
		}
		out = append(out, warmup[r.lo:r.lo+quota]...)
		remaining -= quota
		if remaining == 0 {
			break
		}
	}
	return out
}
