package proxy

// Compression-aware chunk packing, shared by the A4 uplink packer (agent
// write) and the A4c downlink packer (server read/aread): given a seal-input
// budget — the number of compressed bytes a DNS name or TXT response can
// carry — pick how much PLAINTEXT to feed the compressor so each round
// carries the most payload the wire allows. On an incompressible stream the
// probe fails and the ladder falls back to budget-1, which the raw
// pass-through always fits — byte-for-byte the behavior of a fixed chunker.

// packerMaxGrowth caps how far past the raw cap the packer may reach into
// src per chunk (relative to budget): 4x bounds the probe Encodes and the
// rc.mu hold time of the downlink caller at a pathological ratio while
// still letting a healthy 3:1 stream land near its true maximum.
const packerMaxGrowth = 4

// PickWriteChunkLen returns the length of the prefix of src to submit as one
// chunk such that the compressed payload (flag byte included) stays within
// budget bytes — the seal-input cap the wire permits — plus the compression
// ratio observed, so the caller can bias the next chunk's probe.
//
// ratioHint is the fitted plaintext/encoded ratio of recent chunks (>1
// means the compressor is squeezing); pass 0 to bootstrap. The packer
// shrinks from the hint-sized guess until the chunk fits, then DOUBLE-GROWS
// back up while each larger chunk still fits, and finally probes once at
// budget/encLen scale to land near the true maximum — slow convergence to
// the cap is exactly the failure mode that made the A4 win invisible.
func PickWriteChunkLen(c *Compressor, src []byte, budget int, ratioHint float64) (int, float64) {
	// Raw pass-through is 1 flag byte + L plaintext; the result must still
	// fit `budget`, so the no-compression ceiling is budget-1.
	capLo := budget - 1
	if capLo < 1 {
		return 0, 1
	}
	if len(src) <= capLo {
		return len(src), 1
	}
	hi := 2 * budget // aggressive bootstrap: the packer must OVERSHOOT then shrink
	if ratioHint > 1 {
		hi = int(float64(budget) * ratioHint * 0.85) // fitted guess, slight slack
	}
	maxTake := min(len(src), capLo*packerMaxGrowth)
	if hi > maxTake {
		hi = maxTake
	}
	if hi < capLo+1 {
		hi = capLo + 1
	}
	for l := hi; ; {
		enc := c.Encode(src[:l])
		if len(enc) > budget {
			if l <= capLo+1 {
				// Nothing past the raw cap compresses: the raw pass-through
				// chunk, pre-A4-fallback for incompressible data.
				return capLo, 1
			}
			l = max(capLo+1, l*2/3)
			continue
		}
		// Fits: grow toward the maximum while doubling still fits.
		best, bestEnc := l, len(enc)
		for best*2 <= maxTake {
			n := best * 2
			e := len(c.Encode(src[:n]))
			if e > budget {
				break
			}
			best, bestEnc = n, e
		}
		// One refinement from the known good point toward the exact fit.
		if budget-bestEnc >= 4 && best < maxTake {
			n := min(maxTake, int(float64(best)*float64(budget)/float64(max(bestEnc, 1))))
			if n > best {
				if e := len(c.Encode(src[:n])); e <= budget {
					best, bestEnc = n, e
				}
			}
		}
		return best, float64(best) / float64(max(bestEnc, 1))
	}
}
