package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// C1 ADDITIONAL-section uplink: one TXT record beside the EDNS OPT carries a
// bundle of sealed awrite chunks as [u16be ct-length][ciphertext] frames, so
// one DNS round-trip ships several chunks instead of the ~85 B a QNAME can
// hold (the qname ceiling maxAxchgWriteWithReserve computes). Both peers
// share this framing; the record's owner name is a compression pointer to
// the question name, so the only added wire cost is the bundle.
//
// The stream is carved into ≤254-byte TXT character-strings, so chunk frame
// boundaries survive any string splitting and the receiver reassembles by
// concatenating the strings back before walking the frames.
const (
	// ExtraUplinkFrameLen is the [u16be length] prefix per bundled chunk.
	ExtraUplinkFrameLen = 2
	// ExtraUplinkCharStringMax is the DNS TXT character-string byte limit.
	ExtraUplinkCharStringMax = 254
	// ExtraUplinkMaxChunks bounds one bundle chunk count on BOTH sides: the
	// agent packs at most this many chunks per round-trip and the server
	// refuses larger bundles, keeping per-query work (an AEAD open per chunk)
	// bounded against hostile senders. Sized so the agent's outstanding-seq
	// distance stays inside the server's awriteWindow with room to spare.
	ExtraUplinkMaxChunks = 12
	// ExtraUplinkMaxRDBytes is the hard cap on one bundle's framed bytes —
	// the server-side acceptance bound for hostile queries.
	ExtraUplinkMaxRDBytes = 4096
)

// ExtraUplinkRDBudget is the framed-byte budget the agent packs one bundle
// against. A UDP query must survive real networks: 1232 B is the DNS
// industry's "flag day" payload ceiling, and headers + qname + EDNS OPT eat
// ~300 B of it, so ~900 B of framed ciphertext (6-8 chunks) is all a UDP
// bundle may carry. TCP queries have no such ceiling and simply cap at
// ExtraUplinkMaxChunks.
func ExtraUplinkRDBudget(tcp bool) int {
	if tcp {
		return ExtraUplinkMaxRDBytes
	}
	return 900
}

// ExtraUplinkFramesSize returns the framed byte size a bundle of these
// ciphertexts occupies in the ADDITIONAL record's RDATA.
func ExtraUplinkFramesSize(chunks [][]byte) int {
	total := 0
	for _, ct := range chunks {
		total += ExtraUplinkFrameLen + len(ct)
	}
	return total
}

// EncodeExtraUplinkFrames renders the bundle into TXT character-strings of
// at most ExtraUplinkCharStringMax bytes. The caller is expected to have
// packed the run against ExtraUplinkRDBudget; this function enforces the
// hard wire limits and errors out instead of emitting an unsendable record.
func EncodeExtraUplinkFrames(chunks [][]byte) ([][]byte, error) {
	if len(chunks) == 0 {
		return nil, errors.New("no extra uplink chunks")
	}
	if len(chunks) > ExtraUplinkMaxChunks {
		return nil, fmt.Errorf("extra uplink bundle too large: %d chunks", len(chunks))
	}
	if ExtraUplinkFramesSize(chunks) > ExtraUplinkMaxRDBytes {
		return nil, errors.New("extra uplink bundle exceeds the wire cap")
	}
	frames := make([]byte, 0, ExtraUplinkFramesSize(chunks))
	for _, ct := range chunks {
		if len(ct) == 0 {
			return nil, errors.New("empty extra uplink chunk")
		}
		if ExtraUplinkFrameLen+len(ct) > 0xFFFF {
			return nil, errors.New("extra uplink chunk too large")
		}
		var hdr [ExtraUplinkFrameLen]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(ct)))
		frames = append(frames, hdr[:]...)
		frames = append(frames, ct...)
	}
	out := make([][]byte, 0, (len(frames)+ExtraUplinkCharStringMax-1)/ExtraUplinkCharStringMax)
	for len(frames) > 0 {
		n := min(ExtraUplinkCharStringMax, len(frames))
		out = append(out, frames[:n])
		frames = frames[n:]
	}
	return out, nil
}

// DecodeExtraUplinkFrames reassembles the [u16be len][ciphertext] stream
// from the ADDITIONAL TXT record's character-strings. The framed stream must
// be consumed exactly — trailing junk, a truncated frame or an empty chunk
// is a malformed bundle. chunk i carries the ciphertext for the sequence
// number (bundleMaxSeq - len + 1 + i).
func DecodeExtraUplinkFrames(parts [][]byte) ([][]byte, error) {
	joined := make([]byte, 0, 256)
	for _, s := range parts {
		joined = append(joined, s...)
	}
	var chunks [][]byte
	for len(joined) > 0 {
		if len(joined) < ExtraUplinkFrameLen {
			return nil, errors.New("truncated extra uplink frame header")
		}
		n := int(binary.BigEndian.Uint16(joined[:ExtraUplinkFrameLen]))
		joined = joined[ExtraUplinkFrameLen:]
		if n == 0 {
			return nil, errors.New("empty extra uplink frame")
		}
		if n > len(joined) {
			return nil, errors.New("truncated extra uplink frame")
		}
		ct := make([]byte, n)
		copy(ct, joined[:n])
		chunks = append(chunks, ct)
		joined = joined[n:]
	}
	if len(chunks) == 0 {
		return nil, errors.New("no extra uplink frames")
	}
	if len(chunks) > ExtraUplinkMaxChunks {
		return nil, fmt.Errorf("extra uplink bundle too large: %d chunks", len(chunks))
	}
	return chunks, nil
}
