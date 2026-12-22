package dnsserver

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"

	"github.com/miekg/dns"
)

// This file pins the server side of the C1 ADDITIONAL-section uplink: a
// bundled awrite run (framed sealed chunks in the query's ADDITIONAL TXT
// record, no data labels in the QNAME) applies every chunk of the run and
// echoes "ACK <maxSeq>" — while every shape violation collapses to exactly
// the historic "ERR malformed", because that answer IS the protocol's
// silent-fallback signal for older agents and stripped routes.

// axchgWriteRunArgs builds one axchg query carrying a write run up to
// writeSeq. dataLabels is the classic QNAME presentation (may be empty); a
// bundle rides separately as the `extra` char-strings. Each call needs a
// fresh nonce — the server caches per-nonce answers.
func axchgWriteRunArgs(key [32]byte, cid string, writeSeq uint64, dataLabels []string, nonce uint64) []string {
	args := []string{cid, strconv.FormatUint(writeSeq, 16)}
	args = append(args, dataLabels...)
	args = append(args, strconv.FormatUint(nonce, 16), protocol.SessionMAC(key, "axchg", nonce))
	return args
}

// sealUplinkBytes encrypts one awrite chunk the way the agent does, raw
// (no base32) — the wire form a bundle frame carries. The (dir, seq) nonce
// is deterministic, so re-sealing the same chunk yields identical bytes
// (the agent's seal-once invariant).
func sealUplinkBytes(t *testing.T, rc *reverseConn, seq uint64, plain string) []byte {
	t.Helper()
	return gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, seq, rc.codec.Load().Encode([]byte(plain)))
}

// sealUplinkLabels is the classic presentation of the same chunk: lowercase
// base32 split into <=63-char labels.
func sealUplinkLabels(t *testing.T, rc *reverseConn, seq uint64, plain string) []string {
	t.Helper()
	ct := sealUplinkBytes(t, rc, seq, plain)
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ct))
	return codec.ChunkString(enc, 63)
}

// bundleRun frames sealed chunks for seqs (base .. base+len-1).
func bundleRun(t *testing.T, rc *reverseConn, base uint64, plains []string) [][]byte {
	t.Helper()
	var cts [][]byte
	for i, p := range plains {
		cts = append(cts, sealUplinkBytes(t, rc, base+uint64(i), p))
	}
	framed, err := gproxy.EncodeExtraUplinkFrames(cts)
	if err != nil {
		t.Fatalf("EncodeExtraUplinkFrames: %v", err)
	}
	return framed
}

// readOperator drains what the write path delivered to the operator socket
// until want bytes arrive or the deadline expires (net.Pipe writes complete
// only as the reader consumes them, so this runs concurrently with the
// exchange).
func readOperator(t *testing.T, peer net.Conn, want int) []byte {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer peer.SetReadDeadline(time.Time{})
	got := make([]byte, 0, want)
	buf := make([]byte, 512)
	for len(got) < want {
		n, err := peer.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	return got
}

// TestAxchgWriteBundleAppliesRunAndAcksMax is the happy path: one query
// carries a 3-chunk run in its ADDITIONAL record, the server applies chunks
// (base..max) in order and echoes the run's highest sequence number — the
// one echo shape both presentations share.
func TestAxchgWriteBundleAppliesRunAndAcksMax(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const p1, p2, p3 = "alpha-chunk", "beta-chunk!", "gamma-chunk!!"
	framed := bundleRun(t, rc, 1, []string{p1, p2, p3})

	got := make(chan []byte, 1)
	go func() { got <- readOperator(t, peer, len(p1)+len(p2)+len(p3)) }()

	now := time.Now().UTC()
	resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, 3, nil, 41), now, framed)
	if len(resp) == 0 || resp[0] != "ACK 3" {
		t.Fatalf("bundled run response=%v, want ACK 3 first", resp)
	}
	rc.mu.Lock()
	applied := rc.seqAgentIn
	rc.mu.Unlock()
	if applied != 3 {
		t.Fatalf("seqAgentIn=%d after a 3-chunk run, want 3", applied)
	}
	if delivered := string(<-got); delivered != p1+p2+p3 {
		t.Fatalf("operator got %q, want the run in seq order", delivered)
	}
}

// TestAxchgWriteBundleSplitsRunAcrossRoundTrips covers the agent's cursor
// protocol: a multi-chunk job drains run by run and a later run may overlap
// already-applied seqs (retry after a lost answer). Overlapped chunks
// fast-path inside the run while fresh ones still land, exactly once each.
func TestAxchgWriteBundleSplitsRunAcrossRoundTrips(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	framed1 := bundleRun(t, rc, 1, []string{"one!", "two!"})
	// Run 2 overlaps: chunk 2 (already applied — same (dir,seq) seals to the
	// identical ciphertext) plus fresh chunk 3.
	framed2 := bundleRun(t, rc, 2, []string{"two!", "three"})

	got := make(chan []byte, 1)
	go func() { got <- readOperator(t, peer, len("one!two!three")) }()

	base := time.Now().UTC()
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, 2, nil, 42), base, framed1); len(resp) == 0 || resp[0] != "ACK 2" {
		t.Fatalf("run 1 response=%v, want ACK 2", resp)
	}
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, 3, nil, 43), base.Add(time.Millisecond), framed2); len(resp) == 0 || resp[0] != "ACK 3" {
		t.Fatalf("run 2 response=%v, want ACK 3", resp)
	}
	if delivered := string(<-got); delivered != "one!two!three" {
		t.Fatalf("operator got %q, want every chunk exactly once", delivered)
	}

	// Full duplicate of the settled run: absorbed by the seq counter and the
	// operator sees nothing new.
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, 3, nil, 44), base.Add(2*time.Millisecond), framed2); len(resp) == 0 || resp[0] != "ACK 3" {
		t.Fatalf("duplicate run response=%v, want ACK 3", resp)
	}
	rc.mu.Lock()
	applied := rc.seqAgentIn
	rc.mu.Unlock()
	if applied != 3 {
		t.Fatalf("seqAgentIn=%d after duplicates, want 3", applied)
	}
}

// TestAxchgWriteBundleShapeViolationsAreMalformed pins the fallback signal's
// EXACT shape: every unanswerable write — including the classic empty one an
// old agent or a stripped route still produces — answers the one historic
// "ERR malformed" line. The agent keys its silent downgrade on precisely
// this answer.
func TestAxchgWriteBundleShapeViolationsAreMalformed(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	broken := [][]byte{[]byte("\x00\x05ab")} // frame claims 5 bytes, carries 2
	valid := bundleRun(t, rc, 1, []string{"x"})
	valid3 := bundleRun(t, rc, 1, []string{"x", "y", "z"})
	labels := sealUplinkLabels(t, rc, 1, "x")
	overCap := [][]byte{bytes.Repeat([]byte("\x00\x01\x42"), gproxy.ExtraUplinkMaxChunks+1)}

	now := time.Now().UTC()
	cases := []struct {
		name   string
		seq    uint64
		labels []string
		extra  [][]byte
	}{
		{"no labels no bundle (historic shape)", 1, nil, nil},
		{"labels AND bundle", 1, labels, valid},
		{"bundle longer than the seq base", 2, nil, valid3},
		{"malformed frames", 1, nil, broken},
		{"frames over the chunk cap", 1, nil, overCap},
	}
	nonce := uint64(100)
	for _, tc := range cases {
		nonce++
		resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, tc.seq, tc.labels, nonce), now, tc.extra)
		if len(resp) != 1 || resp[0] != "ERR malformed" {
			t.Fatalf("%s: response=%v, want exactly [ERR malformed]", tc.name, resp)
		}
	}
	// The violations left no residue: a clean run against the same tunnel
	// still applies — the fallback signal never costs the stream. (The pipe
	// needs an active reader for the write to land.)
	got := make(chan []byte, 1)
	go func() { got <- readOperator(t, peer, len("clean")) }()
	framed := bundleRun(t, rc, 1, []string{"clean"})
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, 1, nil, nonce+1), now.Add(time.Millisecond), framed); len(resp) == 0 || resp[0] != "ACK 1" {
		t.Fatalf("clean run after violations=%v, want ACK 1", resp)
	}
	if delivered := string(<-got); delivered != "clean" {
		t.Fatalf("clean run delivered %q after the violations", delivered)
	}
}

// TestAxchgWriteBundleWindow keeps the awriteWindow backpressure semantics
// on the bundled path: a run whose sequence number jumps past the window is
// refused with the same "ERR seq" the QNAME path uses (the agent's worker
// backs off on it), while the window edge is still accepted.
func TestAxchgWriteBundleWindow(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	window := uint64(awriteWindow)
	far := bundleRun(t, rc, window+1, []string{"far-future"})
	// The refusal carries the resync hint as segment 2: "ERR seq" stays the
	// first line (old agents parse exactly that), and "SYNC <appliedHex>"
	// tells the agent how far the stream is confirmed so it can resync its
	// job cursors instead of blind-retrying into the same wall.
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, window+1, nil, 71), time.Now().UTC(), far); len(resp) != 2 || resp[0] != "ERR seq" || resp[1] != "SYNC 0" {
		t.Fatalf("out-of-window bundled run=%v, want [ERR seq SYNC 0]", resp)
	}
	// The window edge is ACCEPTED and acked (an agent riding the window's
	// backpressure must get its echo), but the chunk sits in the OOO buffer
	// until the gap below it fills — stream order is the write invariant.
	edge := bundleRun(t, rc, window, []string{"edge-of-window-ok"})
	wantAck := "ACK " + strconv.FormatUint(window, 16)
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rc.sessionKey, cid, window, nil, 72), time.Now().UTC(), edge); len(resp) == 0 || resp[0] != wantAck {
		t.Fatalf("in-window bundled run=%v, want %s", resp, wantAck)
	}
	rc.mu.Lock()
	applied := rc.seqAgentIn
	ooo := len(rc.oooWrite)
	rc.mu.Unlock()
	if applied != 0 || ooo != 1 {
		t.Fatalf("window-edge chunk: seqAgentIn=%d ooo=%d, want 0 held / 1 buffered (gap below)", applied, ooo)
	}
}

// TestAxchgWriteBundleMatchesClassicBytes is the parity pin: the same sealed
// chunk delivered via QNAME labels and via a bundle frame produces the
// identical plaintext at the operator. The presentations are wire variants
// of ONE write and the silent fallback switches between them mid-stream, so
// they must be indistinguishable above the wire.
func TestAxchgWriteBundleMatchesClassicBytes(t *testing.T) {
	s := proxyTestServer(t)
	const payload = "presentation-parity-payload"

	opA, peerA := net.Pipe()
	t.Cleanup(func() { _ = opA.Close(); _ = peerA.Close() })
	cidA, rcA := newReverseTestTunnel(t, s, opA)
	defer s.reverseCloseConn(cidA, rcA, "test done")

	framed, err := gproxy.EncodeExtraUplinkFrames([][]byte{sealUplinkBytes(t, rcA, 1, payload)})
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	go func() { got <- readOperator(t, peerA, len(payload)) }()
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rcA.sessionKey, cidA, 1, nil, 51), time.Now().UTC(), framed); len(resp) == 0 || resp[0] != "ACK 1" {
		t.Fatalf("bundle presentation=%v, want ACK 1", resp)
	}
	viaBundle := string(<-got)

	opB, peerB := net.Pipe()
	t.Cleanup(func() { _ = opB.Close(); _ = peerB.Close() })
	cidB, rcB := newReverseTestTunnel(t, s, opB)
	defer s.reverseCloseConn(cidB, rcB, "test done")
	gotB := make(chan []byte, 1)
	go func() { gotB <- readOperator(t, peerB, len(payload)) }()
	if resp := s.proxyAgentExchange(axchgWriteRunArgs(rcB.sessionKey, cidB, 1, sealUplinkLabels(t, rcB, 1, payload), 52), time.Now().UTC(), nil); len(resp) == 0 || resp[0] != "ACK 1" {
		t.Fatalf("classic presentation=%v, want ACK 1", resp)
	}
	viaLabels := string(<-gotB)
	if viaBundle != viaLabels || viaBundle != payload {
		t.Fatalf("presentation parity broken: bundle=%q labels=%q want %q", viaBundle, viaLabels, payload)
	}
}

// TestExtractUplinkExtraRecoversRawFramesAcrossWire parses a HAND-BUILT raw
// DNS query exactly like the socket path does (miekg unparses and thereby
// ESCAPES binary TXT octets into \DDD form) and requires extractUplinkExtra
// to hand the bundle decoder the peer's original bytes. The C1 frames are
// raw sealed ciphertexts — any escaping left in the stream corrupts every
// frame header and the run would collapse to "ERR malformed" on every query
// (the silent fallback masked this behind "traffic just works").
func TestExtractUplinkExtraRecoversRawFramesAcrossWire(t *testing.T) {
	// Ciphertext-shaped noise: every byte value, escape-lookalikes included.
	raw := make([]byte, 300)
	for i := range raw {
		raw[i] = byte(i)
	}
	copy(raw[80:], []byte(`\000\255\\`))
	cts := [][]byte{raw, []byte("short"), bytes.Repeat([]byte{0x00, 0xFF}, 137)}
	framed, err := gproxy.EncodeExtraUplinkFrames(cts)
	if err != nil {
		t.Fatal(err)
	}

	const qname = "cid.3.axchg.files.test."
	wire := buildExtraUplinkQuery(t, qname, framed)
	var m dns.Msg
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("miekg Unpack of the crafted query: %v", err)
	}
	got := extractUplinkExtra(qname, m.Extra)
	if len(got) == 0 {
		t.Fatal("extractUplinkExtra saw no bundle on the wire form")
	}
	decoded, err := gproxy.DecodeExtraUplinkFrames(got)
	if err != nil {
		t.Fatalf("frames after the wire parse: %v", err)
	}
	if len(decoded) != len(cts) {
		t.Fatalf("decoded %d chunks, want %d", len(decoded), len(cts))
	}
	for i := range cts {
		if !bytes.Equal(decoded[i], cts[i]) {
			t.Fatalf("chunk %d changed across the wire parse\n  want % x\n  got  % x", i, cts[i], decoded[i])
		}
	}
}

// buildExtraUplinkQuery renders the raw wire form of a C1 query: question +
// EDNS OPT + one ADDITIONAL TXT record under the question name whose RDATA
// is the framed bundle in raw character-strings — exactly what the agent's
// buildTXTQueryExtraInto emits.
func buildExtraUplinkQuery(t *testing.T, qname string, framed [][]byte) []byte {
	t.Helper()
	var wire []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], 0x0042)
	hdr[2] = 0x01 // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[10:12], 2) // ARCOUNT: OPT + uplink TXT
	wire = append(wire, hdr[:]...)
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	wire = append(wire, 0)
	wire = append(wire, 0, 16, 0, 1) // QTYPE TXT, QCLASS IN
	var opt [11]byte
	binary.BigEndian.PutUint16(opt[1:3], 41)
	binary.BigEndian.PutUint16(opt[3:5], 8192)
	wire = append(wire, opt[:]...)
	rdlen := 0
	for _, s := range framed {
		rdlen += 1 + len(s)
	}
	// Owner name: 2-byte compression pointer to the question at offset 12.
	rr := []byte{0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0}
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(rdlen))
	rr = append(rr, rl[:]...)
	for _, s := range framed {
		rr = append(rr, byte(len(s)))
		rr = append(rr, s...)
	}
	return append(wire, rr...)
}

// TestAxchgFragmentRetryAppliesBundledWrite pins the "r-" fragment-retry
// write contract: a retry shaped cid/wseq/"r-<budget>-<off>-<seq>"/nonce/smac
// re-serves ONE retained read fragment, but a bundled write may ride the
// same query and MUST be applied before the ACK echoes the agent's declared
// write sequence. The old code answered "ACK <writeSeq>" straight from the
// fragment store — the agent advanced its job cursor past undelivered
// chunks, stranding the byte stream. Kept light ("ACK/EMPTY") when the read
// side is already satisfied past the fetched sequence.
func TestAxchgFragmentRetryAppliesBundledWrite(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const p1, p2, p3 = "frag-alpha", "frag-beta!", "frag-gamma"
	framed := bundleRun(t, rc, 1, []string{p1, p2, p3})

	got := make(chan []byte, 1)
	go func() { got <- readOperator(t, peer, len(p1)+len(p2)+len(p3)) }()

	// The read side is satisfied past this fragment (readAck covers the
	// seq that would be fetched), so the answer is the light pair — the
	// bundled ride-along write must still land first.
	rc.mu.Lock()
	rc.readAck = 5
	rc.mu.Unlock()

	now := time.Now().UTC()
	args := []string{cid, "3", "r-200-0-5", strconv.FormatUint(41, 16), protocol.SessionMAC(rc.sessionKey, "axchg", 41)}
	resp := s.proxyAgentExchange(args, now, framed)
	if len(resp) != 2 || resp[0] != "ACK 3" || resp[1] != "EMPTY" {
		t.Fatalf("fragment retry response=%v, want [ACK 3 EMPTY]", resp)
	}
	if delivered := string(<-got); delivered != p1+p2+p3 {
		t.Fatalf("bundled write on a fragment retry delivered %q, want the full run", delivered)
	}
}
