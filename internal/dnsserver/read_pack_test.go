package dnsserver

import (
	"bytes"
	"math/rand"
	"testing"

	gproxy "gdns2tcp/internal/proxy"
)

// readPackConn assembles a bare reverseConn enough for pickReadPackLocked:
// the drain buffer plus a codec of the requested kind, mirroring the state
// right before a collectAgentRead/collectAxchgRead drain.
func readPackConn(t *testing.T, data []byte, c *gproxy.Compressor) *reverseConn {
	t.Helper()
	rc := &reverseConn{}
	rc.opToAgent.Write(data)
	rc.codec.Store(c)
	return rc
}

// TestPickReadPackLockedGrowsOnCompression is the A4c server-side win
// condition: on a dictionary-compressible drain the read must go PAST the
// historical maxRead-1 cap (that's the extra payload-per-round) while the
// emitted frame still fits the response budget.
func TestPickReadPackLockedGrowsOnCompression(t *testing.T) {
	schema := func(n int) []byte {
		var buf bytes.Buffer
		for i := 0; buf.Len() < n; i++ {
			buf.Write(compressionLineSchema(i))
		}
		return buf.Bytes()[:n]
	}
	dict := gproxy.BuildStreamDict(schema(gproxy.StreamDictWarmup))
	c, err := gproxy.NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	c.SetStreamEmission(true)
	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)

	const maxRead = gproxy.MaxReadBytes
	data := schema(40000)
	rc := readPackConn(t, data, c)
	rc.mu.Lock()
	take := rc.pickReadPackLocked(maxRead)
	rc.mu.Unlock()
	if take <= maxRead-1 {
		t.Fatalf("compressible drain: take=%d, want > %d (A4c growth must fire)", take, maxRead-1)
	}
	if take > (maxRead-1)*4 {
		t.Fatalf("take=%d exceeds the 4x growth cap", take)
	}
	if got := len(c.Encode(data[:take])); got > maxRead {
		t.Fatalf("encoded chunk %d does not fit the response seal-input budget %d", got, maxRead)
	}
}

// TestPickReadPackLockedRawFallback pins the pre-A4c behavior on
// incompressible data: exactly maxRead-1 plaintext, frame fits — a random
// thumbnail must not grow its response frame past the budget.
func TestPickReadPackLockedRawFallback(t *testing.T) {
	c, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	gproxy.EnableDictionaryCompression(false)
	defer gproxy.EnableDictionaryCompression(false)

	const maxRead = gproxy.MaxReadBytes
	rng := rand.New(rand.NewSource(11))
	data := make([]byte, 40000)
	rng.Read(data)
	rc := readPackConn(t, data, c)
	rc.mu.Lock()
	take := rc.pickReadPackLocked(maxRead)
	rc.mu.Unlock()
	if take != maxRead-1 {
		t.Fatalf("random drain: take=%d, want exactly %d", take, maxRead-1)
	}
	if got := len(c.Encode(data[:take])); got > maxRead {
		t.Fatalf("raw chunk %d > budget %d", got, maxRead)
	}
}

// compressionLineSchema is the A5 content class: schema-stationary JSON
// lines with varying ids, used as drillable stream data for the A4c tests.
func compressionLineSchema(i int) []byte {
	return []byte(`{"id":"` + itoaHex(i) + `","seq":` + itoaDec(i) + `,"status":"ok","session":"alive","payload":"chunk-` + itoaDec(i%97) + `","host":"files.melforze.ru","ts":"2026-11-29T00:00:00Z"}` + "\n")
}

func itoaHex(i int) string {
	const hexd = "0123456789abcdef"
	u := uint64(i)*2654435761 + 1
	out := make([]byte, 16)
	for n := range out {
		out[n] = hexd[(u>>uint(4*n))&0xf]
	}
	return string(out)
}

func itoaDec(i int) string {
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
