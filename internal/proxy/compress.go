package proxy

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
)

// The wire flag byte inside each compressed chunk:
//
//	0x00 + raw   — zstd would not shrink it, sent as-is
//	0x01 + zstd  — zstd-encoded without a dictionary, decoder restores plaintext
//	0x02 + zstd  — zstd-encoded with the shared dictionary (A4), same decoder
//	0x03 + zstd  — zstd-encoded with the stream's negotiated dictionary (A5)
//
// The 1-byte prefix is included inside the AEAD plaintext so the integrity
// tag covers the flag bit too: tampering with the flag breaks the seal.
const (
	flagRaw        = 0x00
	flagZstd       = 0x01
	flagZstdDict   = 0x02
	flagStreamDict = 0x03
)

//go:embed zdict.bin
var sharedDictionary []byte

// Emit-side dictionary gate (A4). The DECODER side always understands
// 0x02 — the trained dictionary is baked equally into every binary — but
// the encoder only emits dictionary frames once the operator flips this on
// (EnableDictionaryCompression) for BOTH peers of a deployment. That is the
// rollback safety hatch: a mixed fleet stays on 0x00/0x01 forever until the
// agent and its gdserver counterpart are both updated.
var dictMode atomic.Bool

// EnableDictionaryCompression flips the emit-side dictionary gate on for this
// process. Call it once at startup, only when every peer of the deployment
// runs a dictionary-aware binary (see dictMode above).
func EnableDictionaryCompression(enable bool) { dictMode.Store(enable) }

// DictionaryCompressionEnabled reports the current emit-side gate.
func DictionaryCompressionEnabled() bool { return dictMode.Load() }

// streamDictID is the dictionary ID used for raw-content stream dictionaries
// (see NewCompressorWithDict). Frames tagged 0x03 carry it; the peer decoder
// registers the same ID. Any nonzero value works as long as both peers agree.
const streamDictID = 0x67733164 // "gs1d"

// NewCompressorWithDict builds a Compressor whose dictionary frames reference
// a caller-supplied dictionary instead of the embedded shared one. The
// decoder is seeded with both dictionaries so its output stays interoperable
// with ordinary 0x01/0x02 traffic. Two dictionary shapes are accepted:
//
//   - a full zstd dictionary (zstd --train format, entropy tables included) —
//     used as-is;
//   - a raw content dictionary (any other bytes) — registered via
//     WithEncoderDictRaw/WithDecoderDictRaw with streamDictID, which is the
//     pure-Go path: no zstd CLI, no training subprocess, just picked samples.
//
// This is the compression hook behind the per-stream dictionary experiment
// (E2/A5): before a stream-adapted codec can ship, it must beat Encode with
// the shared dictionary on real content.
func NewCompressorWithDict(dict []byte) (*Compressor, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	decOpts := []zstd.DOption{zstd.WithDecoderMaxMemory(1 << 20)}
	encDict, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderDict(dict))
	if err != nil {
		// Not a full zstd dictionary — treat dict as raw content samples.
		encDict, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderDictRaw(streamDictID, dict))
		decOpts = append(decOpts, zstd.WithDecoderDictRaw(streamDictID, dict), zstd.WithDecoderDicts(sharedDictionary))
		fmt.Fprintf(os.Stderr, "streamdict codec: raw-content dict (id=%#x) len=%d\n", streamDictID, len(dict))
	} else {
		decOpts = append(decOpts, zstd.WithDecoderDicts(sharedDictionary, dict))
		fmt.Fprintf(os.Stderr, "streamdict codec: full zstd dict len=%d\n", len(dict))
	}
	if err != nil {
		_ = enc.Close()
		return nil, err
	}
	dec, err := zstd.NewReader(nil, decOpts...)
	if err != nil {
		_ = enc.Close()
		_ = encDict.Close()
		return nil, err
	}
	return &Compressor{enc: enc, encDict: encDict, dec: dec, dictFlag: flagStreamDict}, nil
}

// Compressor wraps a klauspost zstd encoder + decoder and exposes a
// length-prefixed Encode/Decode pair that picks pass-through when the
// compressed form would not actually save bytes (typical for already-encoded
// payloads like JPEG, ZIP, or AEAD ciphertext).
type Compressor struct {
	enc      *zstd.Encoder // plain frames (0x01)
	encDict  *zstd.Encoder // dictionary frames (0x02 shared / 0x03 stream, A4/A5)
	dec      *zstd.Decoder // decodes 0x01 plain frames and this codec's dict frames
	dictFlag byte          // flag byte this codec stamps on its dictionary frames
	// streamEmission gates 0x03 (stream-dictionary) frames distinct from the
	// process-wide dictMode: a stream codec is installed for DECODING as
	// soon as its dictionary is known, but the peer only learns the
	// dictionary via the adict handshake — emission flips on after the acks
	// (see maybeShipStreamDict). Zero value = off.
	streamEmission atomic.Bool
}

// SetStreamEmission flips 0x03 (stream-dictionary) frame emission on or off
// for this codec. Decoding is unaffected: use it the moment the dictionary
// is known locally, and only emit once the PEER has acked the dictionary
// (adict handshake), so a 0x03 frame can never arrive where it is unknown.
func (c *Compressor) SetStreamEmission(on bool) { c.streamEmission.Store(on) }

// Close releases the zstd encoder/decoder resources held by this codec. It
// is meant for throwaway codecs — notably the probe codec the item-(1) gain
// gate (StreamDictWorthShipping) builds and immediately discards. NEVER
// Close the shared compressor from GetCompressor: that codec is process-wide
// and still in use by every tunnel.
func (c *Compressor) Close() {
	if c == nil {
		return
	}
	if c.enc != nil {
		_ = c.enc.Close()
	}
	if c.encDict != nil {
		_ = c.encDict.Close()
	}
	if c.dec != nil {
		c.dec.Close()
	}
}

// emitDictFrame reports whether dictionary frames should be emitted by this
// codec: the process-wide A4 gate must be on AND, for stream codecs, the
// peer must have acked the dictionary first.
func (c *Compressor) emitDictFrame() bool {
	if !dictMode.Load() {
		return false
	}
	return c.dictFlag != flagStreamDict || c.streamEmission.Load()
}

var (
	sharedCompressor    *Compressor
	sharedCompressorErr error
	sharedCompressorMu  sync.Mutex
)

// GetCompressor returns a process-wide shared Compressor. Both the
// klauspost encoder and decoder are safe for concurrent use, so a single
// instance services every cid without per-tunnel allocations.
func GetCompressor() (*Compressor, error) {
	sharedCompressorMu.Lock()
	defer sharedCompressorMu.Unlock()
	if sharedCompressor != nil || sharedCompressorErr != nil {
		return sharedCompressor, sharedCompressorErr
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		sharedCompressorErr = err
		return nil, err
	}
	encDict, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderDict(sharedDictionary))
	if err != nil {
		_ = enc.Close()
		sharedCompressorErr = err
		return nil, err
	}
	// One decoder serves both frame kinds: a dictionary-aware decoder also
	// decodes plain frames that reference no dictionary content.
	dec, err := zstd.NewReader(nil, zstd.WithDecoderDicts(sharedDictionary), zstd.WithDecoderMaxMemory(1<<20))
	if err != nil {
		_ = enc.Close()
		_ = encDict.Close()
		sharedCompressorErr = err
		return nil, err
	}
	sharedCompressor = &Compressor{enc: enc, encDict: encDict, dec: dec, dictFlag: flagZstdDict}
	return sharedCompressor, nil
}

// encodeScratchPool recycles intermediate slices used by Encode for the
// zstd output before it's wrapped with the flag byte. Profile showed the
// previous `EncodeAll(src, nil)` allocation accounted for ~75% of
// server-side allocations on bulk transfers.
var encodeScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

// Encode returns src wrapped with a single-byte flag indicating whether
// the body is raw, plain-zstd, or shared-dictionary zstd (A4). The
// pass-through branch fires when zstd's frame overhead would make the
// payload bigger — which happens on small or already-incompressible inputs.
//
// The caller owns the returned slice; it's a fresh allocation each call
// so it can safely cross goroutine boundaries (e.g. into a response
// buffer). The internal zstd scratch buffer is pooled.
func (c *Compressor) Encode(src []byte) []byte {
	sp := encodeScratchPool.Get().(*[]byte)
	defer func() {
		encodeScratchPool.Put(sp)
	}()

	if c.emitDictFrame() {
		// A4/A5: try a dictionary frame first — on protocol-shaped payloads
		// the dictionary squeezes where a plain frame just loses to its own
		// ~12-byte header. The flag byte names WHICH dictionary was used
		// (0x02 shared, 0x03 stream-negotiated), so a legacy decoder rejects
		// exactly what it cannot restore.
		*sp = append((*sp)[:0], 0)
		dicted := c.encDict.EncodeAll(src, *sp)
		if len(dicted)-1 < len(src) {
			dicted[0] = c.dictFlag
			out := make([]byte, len(dicted))
			copy(out, dicted)
			*sp = dicted
			return out
		}
	}

	// Plain path. Reserve byte 0 for the flag; encode into [1:].
	*sp = append((*sp)[:0], 0)
	encoded := c.enc.EncodeAll(src, *sp)
	if len(encoded)-1 < len(src) {
		encoded[0] = flagZstd
		out := make([]byte, len(encoded))
		copy(out, encoded)
		*sp = encoded
		return out
	}
	*sp = encoded
	out := make([]byte, 1+len(src))
	out[0] = flagRaw
	copy(out[1:], src)
	return out
}

// Decode is Encode's inverse. An empty input or an unrecognized flag byte
// is treated as a protocol error so the caller can reset the tunnel rather
// than feed garbage to upstream.
func (c *Compressor) Decode(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, errors.New("empty compressed payload")
	}
	switch src[0] {
	case flagRaw:
		out := make([]byte, len(src)-1)
		copy(out, src[1:])
		return out, nil
	case flagZstd, flagZstdDict, flagStreamDict:
		// c.dec registers this codec's dictionary (the shared one for
		// 0x02, the stream's for 0x03), so it decodes plain and its own
		// dictionary frames; misuse of an unknown future flag still falls
		// through to the error below.
		return c.dec.DecodeAll(src[1:], nil)
	default:
		return nil, fmt.Errorf("unknown compression flag %#x", src[0])
	}
}
