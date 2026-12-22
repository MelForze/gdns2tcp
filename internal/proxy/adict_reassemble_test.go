package proxy

import (
	"bytes"
	"testing"
)

// TestDictReassembleInvariant traps the exact corruption the live-rig
// "CRC check failed" investigation points at: the adict reassembly buffer
// must be write-once per byte. Retransmitted fragments (identical bytes,
// whatever the nonce) are absorbed silently — that is the protocol's
// idempotency contract — but a fragment that DISAGREES with an
// already-covered byte means two different dictionaries are mixing into one
// buffer, and must surface as a conflict so the caller can abort the ship
// with "ERR dict" instead of installing a hybrid dictionary whose 0x03
// frames decode into silently wrong bytes (wrong-dict decode reports
// exactly "CRC check failed" — see TestStreamDictCrossDictSignature).
func TestDictReassembleInvariant(t *testing.T) {
	dictA := bytes.Repeat([]byte("sphinx-of-black-quartz-judge-my-vow-"), 58) // 2030B
	dictB := bytes.Repeat([]byte("THE-QUICK-BROWN-FOX-JUMPS-OVER-THE-LAZY-"), 49)

	// Assemble dictA from 64-byte fragments.
	const frag = 64
	buf := make([]byte, len(dictA))
	cover := make([]byte, len(dictA))
	totalNew := 0
	for off := 0; off < len(dictA); off += frag {
		end := off + frag
		if end > len(dictA) {
			end = len(dictA)
		}
		newly, conflict := DictReassembleInsert(buf, cover, off, dictA[off:end])
		if conflict {
			t.Fatalf("clean fragment at off=%d reported a conflict", off)
		}
		totalNew += newly
	}
	if totalNew != len(dictA) {
		t.Fatalf("coverage count = %d, want %d", totalNew, len(dictA))
	}

	// Simulate the network doing its job: late duplicate fragments with the
	// SAME bytes (the retransmit-with-new-nonce shape) must be absorbed
	// byte-idempotently — zero new coverage, zero conflict, buffer intact.
	for _, off := range []int{0, 64, len(dictA) - frag, len(dictA)/2 - frag/2} {
		end := off + frag
		newly, conflict := DictReassembleInsert(buf, cover, off, dictA[off:end])
		if conflict || newly != 0 {
			t.Fatalf("duplicate retransmit at off=%d: newly=%d conflict=%v (want 0, false)", off, newly, conflict)
		}
	}
	if !bytes.Equal(buf, dictA) {
		t.Fatal("duplicate retransmits modified the reassembly buffer")
	}

	// The corruption shape: a fragment of ANOTHER dictionary arrives for an
	// already-covered range (foreign stream's ship, aliased tunnel label,
	// confused retransmit). It must be reported as a conflict BEFORE a
	// single covered byte flips.
	newly, conflict := DictReassembleInsert(buf, cover, frag, dictB[frag:2*frag])
	if !conflict {
		t.Fatal("foreign-dictionary fragment was NOT flagged as a conflict")
	}
	if newly != 0 {
		t.Fatalf("foreign fragment claimed %d new bytes", newly)
	}
	if !bytes.Equal(buf, dictA) {
		t.Fatal("foreign fragment modified the reassembly buffer after the fact")
	}

	// Partially-overlapping foreign fragment (starts in a coverage hole, runs
	// into covered bytes): the hole fills, the disagreement surfaces.
	holes := make([]byte, len(dictA))
	holesCover := make([]byte, len(dictA))
	_, _ = DictReassembleInsert(holes, holesCover, 0, dictA[:frag])
	_, _ = DictReassembleInsert(holes, holesCover, frag, dictA[frag:2*frag])
	// Fragment spanning [frag/2, frag/2+frag) with dictB content.
	newly, conflict = DictReassembleInsert(holes, holesCover, frag/2, dictB[:frag])
	if !conflict {
		t.Fatal("overlapping foreign fragment was NOT flagged as a conflict")
	}
	_ = newly

	// Out-of-range fragment counts as conflict too (never writes).
	_, conflict = DictReassembleInsert(buf, cover, len(dictA)-4, dictA[:frag])
	if !conflict {
		t.Fatal("out-of-range fragment was not flagged")
	}

	// And the completed buffer still fingerprints as dictA content would.
	if StreamDictFingerprint(buf) != StreamDictFingerprint(dictA) {
		t.Fatal("fingerprint drifted after the conflict probes")
	}
}
