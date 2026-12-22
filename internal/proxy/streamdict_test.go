package proxy

import (
	"bytes"
	"fmt"
	"testing"
)

// TestBuildStreamDictShape pins the raw-content sample picker (item 3):
// exact size, deterministic output, one window per warmup band with the
// coverage tier pinned at the band start and the frequency tier sliding
// inside its band, nil on a too-short sample.
//
// Layout under test (StreamDictRichSampling ON — the default): the warmup is
// split into StreamDictWindows equal bands of len/8 bytes. Window i is the
// 256 B slice of warmup byte i*band+slide … for EVEN i the slide is 0 (pure
// coverage: an even positional spread over the whole warmup), for ODD i the
// slide moves the window inside its band to the highest-scoring candidate
// (summed 8-gram repetition weight, so it lands on repeated regions).
// Exact offsets come from streamDictSpans — the picker's own span output is
// the layout contract, and the copy contract is checked against it.
func TestBuildStreamDictShape(t *testing.T) {
	warmup := make([]byte, StreamDictWarmup)
	for i := range warmup {
		warmup[i] = byte(i * 7)
	}
	d1 := BuildStreamDict(warmup)
	d2 := BuildStreamDict(append([]byte(nil), warmup...))
	if len(d1) != StreamDictLen {
		t.Fatalf("dict len=%d, want %d", len(d1), StreamDictLen)
	}
	if !bytes.Equal(d1, d2) {
		t.Fatal("BuildStreamDict is not deterministic")
	}
	spans := streamDictSpans(warmup)
	if len(spans) != StreamDictWindows {
		t.Fatalf("picker produced %d windows, want %d", len(spans), StreamDictWindows)
	}
	band := len(warmup) / StreamDictWindows
	for i, sp := range spans {
		// Every window lies fully inside its own band: the bands tile the
		// warmup evenly and each window is exactly one StreamDictWindowSize
		// wide, so the 2048 B dictionary covers all 8 eighths exactly once
		// and windows can never overlap.
		if sp[0] < i*band || sp[1] > (i+1)*band || sp[1]-sp[0] != StreamDictWindowSize {
			t.Fatalf("window %d span %v outside band [%d,%d)", i, sp, i*band, (i+1)*band)
		}
		// Coverage tier (even index): pinned at the band start.
		if i%2 == 0 && sp[0] != i*band {
			t.Fatalf("coverage window %d at %d, want band start %d", i, sp[0], i*band)
		}
		// Copy contract: dict slot i is exactly warmup[span].
		got := d1[i*StreamDictWindowSize : (i+1)*StreamDictWindowSize]
		if !bytes.Equal(got, warmup[sp[0]:sp[1]]) {
			t.Fatalf("window %d not copied from span %v", i, sp)
		}
	}
	// Frequency tier tie-break: on a PERFECTLY uniform warmup every
	// candidate scores identically (all grams have identical weight), and
	// the argmax must resolve the tie at the lowest offset of the band.
	// This is the deterministic-layout pin for the odd windows.
	uniform := make([]byte, StreamDictWarmup)
	for i, sp := range streamDictSpans(uniform) {
		if sp[0] != i*band {
			t.Fatalf("uniform warmup: window %d at %d, want tie-break at band start %d", i, sp[0], i*band)
		}
	}
	if got := BuildStreamDict(warmup[:StreamDictLen-1]); got != nil {
		t.Fatal("short warmup must yield nil (no dictionary worth shipping)")
	}
}

// TestStreamDictFreqBias pins the frequency tier's behavioral contract
// (item 3): a band-local block of hot repeated content — far from every
// coverage anchor (band starts) — must pull its band's frequency window onto
// it, while its band keeps the window INSIDE the band. The marker block is
// exactly StreamDictWindowSize bytes so the expected window position is
// unambiguous. The filler around it is high-entropy per line (no boilerplate
// repetition) so the hot block is unambiguously the most-repeated region of
// the whole warmup — the property the tier actually encodes.
func TestStreamDictFreqBias(t *testing.T) {
	band := StreamDictWarmup / StreamDictWindows // 16384
	if band < 2*StreamDictWindowSize {
		t.Fatalf("fixture needs bands wider than 2 windows, got %d", band)
	}
	// Warmup of high-entropy filler: deterministic pseudo-random bytes, so
	// filler 8-grams occur once (modulo hash-table noise) anywhere.
	warmup := make([]byte, StreamDictWarmup)
	x := uint64(0x243F6A8885A308D3)
	for i := range warmup {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		warmup[i] = byte(x)
	}
	// Drop a 256 B hot block — one 8-byte token repeated 32 times — deep
	// inside band 1 (odd: frequency tier) and nothing anywhere else. Every
	// 8-gram of the block is one of 8 rotations occurring 32x; filler grams
	// occur once.
	hot := bytes.Repeat([]byte("HOTMARKR"), StreamDictWindowSize/8)
	hotAt := band + 1024 // multiple of the 32 B candidate stride, not the band start
	copy(warmup[hotAt:], hot)

	spans := streamDictSpans(warmup)
	got := BuildStreamDict(warmup)
	if !bytes.Contains(got, hot) {
		t.Fatal("frequency window missed the hot repeated block — the picker is not repetition-biased")
	}
	if spans[1][0] != hotAt || spans[1][1] != hotAt+StreamDictWindowSize {
		t.Fatalf("band 1 frequency window at %v, want exactly the hot block [%d,%d]", spans[1], hotAt, hotAt+StreamDictWindowSize)
	}
	// Deterministic layout: band 1's window must still live in band 1, and
	// the even bands stay pinned at their band starts.
	if spans[1][0] < band || spans[1][1] > 2*band {
		t.Fatalf("frequency window %v escaped band 1", spans[1])
	}
	for i := 0; i < StreamDictWindows; i += 2 {
		if spans[i][0] != i*band {
			t.Fatalf("coverage window %d at %d, want %d", i, spans[i][0], i*band)
		}
	}
}

// TestStreamDictSamplingCompressionImpact measures item (3)'s effect on the
// wire: the legacy positional scatter vs the new coverage+frequency picker,
// encoded through the stream codec on a held-out slice of the same
// schema-stationary fixture, with the fallback (no stream dict) encoding as
// the baseline. It logs the encoded sizes — the "before vs after" numbers —
// and pins correctness (byte-exact roundtrip, exact shape) rather than an
// inequality: compression margins between two good dictionaries on one
// fixture are fixture noise, the roundtrip and shape pins are contracts.
func TestStreamDictSamplingCompressionImpact(t *testing.T) {
	// Schema-stationary generator mixing JSON and syslog-ish lines with
	// varying ids, deterministic; 144 KiB total: first 128 KiB are the
	// warmup both pickers see, the trailing 8 KiB is held out (dictionary
	// windows can only come from the warmup).
	gen := func(i int) []byte {
		if i%2 == 0 {
			return []byte(`{"id":"` + hexID(i) + `","seq":` + itoa(i) + `,"status":"ok","session":"alive","payload":"chunk-` + itoa(i%97) + `","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}` + "\n")
		}
		return []byte("level=info ts=2026-11-28T19:00:00Z id=" + hexID(i) + " msg=\"worker heartbeat\" host=files.melforze.ru\n")
	}
	data := make([]byte, 0, StreamDictWarmup+8<<10+512)
	for i := 0; len(data) < StreamDictWarmup+8<<10; i++ {
		data = append(data, gen(i)...)
	}
	warmup, eval := data[:StreamDictWarmup], data[StreamDictWarmup:]

	// Before (item 3 OFF): the exact legacy scatter — windows at
	// i*(len/(W+1)), no frequency bias.
	step := len(warmup) / (StreamDictWindows + 1)
	if step < StreamDictWindowSize {
		step = StreamDictWindowSize
	}
	legacy := make([]byte, 0, StreamDictLen)
	for i := 0; i < StreamDictWindows; i++ {
		off := i * step
		if off+StreamDictWindowSize > len(warmup) {
			break
		}
		legacy = append(legacy, warmup[off:off+StreamDictWindowSize]...)
	}
	// After (item 3 ON): the shipped picker.
	rich := BuildStreamDict(warmup)
	if len(rich) != StreamDictLen {
		t.Fatalf("rich dict len=%d, want %d", len(rich), StreamDictLen)
	}

	fallback, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)
	encodeTotal := func(c *Compressor) int {
		total := 0
		for off := 0; off < len(eval); off += StreamDictEvalChunk {
			end := off + StreamDictEvalChunk
			if end > len(eval) {
				end = len(eval)
			}
			chunk := eval[off:end]
			enc := c.Encode(chunk)
			total += len(enc)
			dec, err := c.Decode(enc)
			if err != nil || !bytes.Equal(dec, chunk) {
				t.Fatalf("roundtrip broken at %d: err=%v equal=%v", off, err, bytes.Equal(dec, chunk))
			}
		}
		return total
	}
	streamCodec := func(dict []byte) *Compressor {
		c, err := NewCompressorWithDict(dict)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		c.SetStreamEmission(true)
		return c
	}
	base := encodeTotal(fallback)
	legacyBytes := encodeTotal(streamCodec(legacy))
	richBytes := encodeTotal(streamCodec(rich))
	t.Logf("held-out eval=%dB: fallback=%dB legacy-dict=%dB rich-dict=%dB (rich vs legacy %+.1f%%, vs fallback %+.1f%%)",
		len(eval), base, legacyBytes, richBytes,
		float64(richBytes-legacyBytes)/float64(legacyBytes)*100,
		float64(richBytes-base)/float64(base)*100)
	if richBytes > base {
		t.Fatalf("rich dict lost to the fallback on schema-stationary data (%d > %d)", richBytes, base)
	}
}

// TestStreamDictWorthShipping pins the item (1) ship/no-ship gate. Three
// fixture classes, same gate:
//
//   - schema-stationary with per-line variance (the e2e/production class):
//     the stream dictionary wins by a clear margin -> must ship;
//   - marginal: very short, low-variance JSON where the shared fallback
//     already covers most of the redundancy (measured margin ~10.9%, just
//     under the StreamDictMinGainPercent bar) -> must skip;
//   - incompressible pseudo-random bytes: both encodings land at raw ->
//     must skip.
//
// The test logs each measured margin so the gate's calibration is visible in
// test output. Flipping StreamDictAdaptiveSelect off must restore the
// unconditional (pre-gate) shipping behavior for every class.
func TestStreamDictWorthShipping(t *testing.T) {
	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	// Ship class: schema-stationary with varying ids — the shape of the
	// e2e download fixture and typical JSON/log streams.
	stationary := make([]byte, 0, StreamDictWarmup)
	for i := 0; len(stationary) < StreamDictWarmup; i++ {
		stationary = append(stationary, fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-29T00:00:00Z"}`+"\n", uint64(i)*2654435761, i, i%97)...)
	}
	// Marginal class: short low-variance lines — the dictionary wins, but
	// not by the clear margin its ~2 KiB transfer deserves.
	marginal := make([]byte, 0, StreamDictWarmup)
	for i := 0; len(marginal) < StreamDictWarmup; i++ {
		marginal = append(marginal, fmt.Sprintf(`{"id":"%s","seq":%s,"status":"ok","session":"alive"}`+"\n", hexID(i), itoa(i))...)
	}
	// Incompressible class: deterministic pseudo-random bytes (xorshift).
	random := make([]byte, StreamDictWarmup)
	x := uint64(0x9E3779B97F4A7C15)
	for i := range random {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		random[i] = byte(x)
	}

	if d := BuildStreamDict(stationary); d == nil || !StreamDictWorthShipping(stationary, d) {
		t.Fatalf("adaptive gate refused a schema-stationary stream — must ship (%s)", gateMarginLog(stationary))
	}
	if d := BuildStreamDict(marginal); d == nil || StreamDictWorthShipping(marginal, d) {
		t.Fatalf("adaptive gate shipped a marginal stream below the clear margin — must skip (%s)", gateMarginLog(marginal))
	}
	if d := BuildStreamDict(random); d == nil || StreamDictWorthShipping(random, d) {
		t.Fatalf("adaptive gate shipped an incompressible stream — must skip (%s)", gateMarginLog(random))
	}
	t.Logf("gate margins: %s | %s | %s", gateMarginLog(stationary), gateMarginLog(marginal), gateMarginLog(random))

	// Isolation knob: off = always ship, the pre-item-(1) behavior.
	StreamDictAdaptiveSelect = false
	defer func() { StreamDictAdaptiveSelect = true }()
	for _, warmup := range [][]byte{stationary, marginal, random} {
		if d := BuildStreamDict(warmup); d == nil || !StreamDictWorthShipping(warmup, d) {
			t.Fatal("StreamDictAdaptiveSelect=false must restore unconditional shipping")
		}
	}
}

// gateMarginLog renders "fallback/stream/margin=…" for one warmup — the
// calibration numbers behind the item (1) decision, surfaced in test output.
func gateMarginLog(warmup []byte) string {
	dict := BuildStreamDict(warmup)
	eval := streamDictEvalSample(warmup)
	fallback, err := GetCompressor()
	if err != nil {
		return "fallback unavailable"
	}
	stream, err := NewCompressorWithDict(dict)
	if err != nil {
		return "stream codec unavailable"
	}
	defer stream.Close()
	stream.SetStreamEmission(true)
	fb, sc := 0, 0
	for off := 0; off < len(eval); off += StreamDictEvalChunk {
		end := off + StreamDictEvalChunk
		if end > len(eval) {
			end = len(eval)
		}
		fb += len(fallback.Encode(eval[off:end]))
		sc += len(stream.Encode(eval[off:end]))
	}
	return fmt.Sprintf("eval=%dB fallback=%dB stream=%dB margin=%.1f%%", len(eval), fb, sc, float64(fb-sc)/float64(fb)*100)
}

// TestStreamDictRichSamplingToggle pins the item (3) isolation knob: with
// StreamDictRichSampling off the picker must produce the exact legacy
// positional scatter (bit-compatible with dictionaries shipped before the
// sampling change).
func TestStreamDictRichSamplingToggle(t *testing.T) {
	warmup := make([]byte, StreamDictWarmup)
	for i := range warmup {
		warmup[i] = byte(i * 7)
	}
	step := len(warmup) / (StreamDictWindows + 1)
	if step < StreamDictWindowSize {
		step = StreamDictWindowSize
	}
	want := make([]byte, 0, StreamDictLen)
	for i := 0; i < StreamDictWindows; i++ {
		want = append(want, warmup[i*step:i*step+StreamDictWindowSize]...)
	}

	StreamDictRichSampling = false
	got := BuildStreamDict(warmup)
	StreamDictRichSampling = true
	if !bytes.Equal(got, want) {
		t.Fatal("StreamDictRichSampling=false must reproduce the legacy scatter bit-for-bit")
	}
}

// hexID derives a deterministic 16-hex-char pseudo id from i — enough
// per-line variance to keep chunks realistic without real randomness.
func hexID(i int) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 16)
	for n := range out {
		out[n] = digits[(i*31+n*7+i/(n+1))%16]
	}
	return string(out)
}

// itoa avoids importing strconv just for test payloads.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		b[n] = '-'
	}
	return string(b[n:])
}

// TestStreamCodecRoundtripAndEmissionGates pins the A5 codec contract:
// byte-exact roundtrip with a raw-content dictionary, decode-only until
// SetStreamEmission flips, and a hard failure (never silent garbage) when a
// plain shared codec meets a 0x03 frame it cannot restore.
func TestStreamCodecRoundtripAndEmissionGates(t *testing.T) {
	// Warmup and payload come from ONE schema-stationary stream (the A5
	// sweet spot): distinct random-ish ids keep chunks realistic while the
	// repeated field names/structure are exactly what the dictionary must
	// capture to emit 0x03 frames at all.
	schema := func(i int) []byte {
		return []byte(`{"id":"` + hexID(i) + `","seq":` + itoa(i) + `,"status":"ok","session":"alive","payload":"chunk-` + itoa(i%97) + `","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`)
	}
	warmup := make([]byte, 0, StreamDictWarmup)
	for i := 0; len(warmup) < StreamDictWarmup; i++ {
		warmup = append(warmup, schema(i)...)
		warmup = append(warmup, '\n')
	}
	dict := BuildStreamDict(warmup)
	sender, err := NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := GetCompressor()
	if err != nil {
		t.Fatal(err)
	}

	EnableDictionaryCompression(true)
	defer EnableDictionaryCompression(false)

	payload := schema(900001)
	if len(payload) < 80 {
		t.Fatal("payload too small to be a realistic chunk")
	}

	// Decode-only phase: frames must stay plain/shared (NOT 0x03) even
	// though a dictionary is installed and the emission gate is global.
	enc := sender.Encode(payload)
	if enc[0] != flagZstdDict && enc[0] != flagZstd && enc[0] != flagRaw {
		t.Fatalf("pre-ack frame flag=%#x, stream (0x03) emission must start closed", enc[0])
	}

	sender.SetStreamEmission(true)
	enc = sender.Encode(payload)
	if enc[0] != flagStreamDict {
		t.Fatalf("post-ack frame flag=%#x, want 0x03 stream-dictionary frame", enc[0])
	}
	dec, err := peer.Decode(enc)
	if err != nil || !bytes.Equal(dec, payload) {
		t.Fatalf("stream frame roundtrip: err=%v equal=%v", err, bytes.Equal(dec, payload))
	}
	// The shared codec must REJECT (not garble) a stream frame.
	if got, err := shared.Decode(enc); err == nil || got != nil {
		t.Fatalf("shared codec decoded a 0x03 frame (err=%v, %d bytes) — must fail closed", err, len(got))
	}

	// The stream codec must keep decoding the older frame kinds.
	EnableDictionaryCompression(false)
	plain := shared.Encode(payload)
	if got, err := peer.Decode(plain); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("stream codec lost 0x00/0x01 compat: err=%v equal=%v", err, bytes.Equal(got, payload))
	}
	EnableDictionaryCompression(true)
	staticFrame := shared.Encode(payload)
	if got, err := peer.Decode(staticFrame); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("stream codec lost 0x02 compat: err=%v equal=%v", err, bytes.Equal(got, payload))
	}
}
