package dnshelpers

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/miekg/dns"
)

// unpackEscaped runs raw character-string octets through the REAL miekg
// unpacker — the exact path every dns.Msg.Unpack of a received query/response
// takes — and returns the escaped Go string form the library stores.
// splitRaw re-carves character-strings at n raw bytes each.
func splitRaw(parts [][]byte, n int) [][]byte {
	var out [][]byte
	for _, p := range parts {
		for len(p) > 0 {
			k := min(n, len(p))
			out = append(out, p[:k])
			p = p[k:]
		}
	}
	return out
}

func unpackEscaped(t *testing.T, rawParts [][]byte) []string {
	t.Helper()
	// Minimal DNS message: header + question "t." + one TXT RR in
	// ADDITIONAL whose RDATA is the raw character-strings.
	var wire []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], 1)
	hdr[2] = 0x01
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[10:12], 1) // ARCOUNT
	wire = append(wire, hdr[:]...)
	qname := []byte{1, 't', 0}
	wire = append(wire, qname...)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], uint16(dns.TypeTXT))
	binary.BigEndian.PutUint16(qt[2:4], uint16(dns.ClassINET))
	wire = append(wire, qt[:]...)
	rdlen := 0
	for _, p := range rawParts {
		rdlen += 1 + len(p)
	}
	rr := []byte{0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0}
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(rdlen))
	rr = append(rr, rl[:]...)
	for _, p := range rawParts {
		rr = append(rr, byte(len(p)))
		rr = append(rr, p...)
	}
	wire = append(wire, rr...)

	var m dns.Msg
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("miekg Unpack: %v", err)
	}
	txt, ok := m.Extra[0].(*dns.TXT)
	if !ok {
		t.Fatalf("extra[0] is %T, want TXT", m.Extra[0])
	}
	return txt.Txt
}

// TestTXTStringBytesMirrorsMiekgUnpack is the bijectivity pin the C1 uplink
// rides on: raw sealed ciphertext octets go through miekg's escape-at-unpack
// and TXTStringBytes must bring back EXACTLY those octets — for every byte
// value, for strings that look like escapes already, and for arbitrary noisy
// corpora. If miekg ever changes its escaping this test pins the drift.
func TestTXTStringBytesMirrorsMiekgUnpack(t *testing.T) {
	corpus := [][][]byte{
		{[]byte("plain ascii 123")},
		{bytes.Repeat([]byte{0x00}, 254)}, // \000 runs
		{bytes.Repeat([]byte{0xFF}, 254)}, // \255 runs
		{[]byte(`\000`)},                  // literal backslash-digits: NOT an escape
		{[]byte(`\12x`)},                  // \X form
		{[]byte(`\\`)},                    // escaped backslash
		{[]byte{'"', '\'', ' ', '@', ';', '(', ')'}},
		{[]byte{0x00, 0x20, 0x7E, 0x7F, 0x80, 0xFF}},
		{[]byte{0x5C, 0x30, 0x30, 0x30}}, // \000 as raw bytes
		{[]byte{0x5C, 0x41}},             // \A as raw bytes
		{[]byte{0x5C}},                   // lone trailing backslash
	}
	// Every single byte value on its own and in a sweep run.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	corpus = append(corpus, [][]byte{all})

	rng := rand.New(rand.NewSource(20261203))
	for i := 0; i < 200; i++ {
		n := 1 + rng.Intn(400)
		b := make([]byte, n)
		rng.Read(b)
		// Sprinkle escape-lookalike runs so the parser meets them head on.
		if i%3 == 0 {
			copy(b, []byte(`\000\\12\`))
		}
		corpus = append(corpus, [][]byte{b})
	}

	for _, rawParts := range corpus {
		// Character-strings are <=255 bytes on the wire; carve like the
		// C1 framing does before feeding the oracle.
		rawParts = splitRaw(rawParts, 254)
		escaped := unpackEscaped(t, rawParts)
		if len(escaped) != len(rawParts) {
			t.Fatalf("miekg changed part count: %d -> %d", len(rawParts), len(escaped))
		}
		got := TXTStringParts(escaped)
		for i := range rawParts {
			if !bytes.Equal(got[i], rawParts[i]) {
				t.Fatalf("raw octets changed across miekg escapes (part %d)\n  raw:   % x\n  esc:   %q\n  back:  % x", i, rawParts[i], escaped[i], got[i])
			}
		}
	}
}
