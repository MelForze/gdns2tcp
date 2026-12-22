package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/dnshelpers"
	gproxy "gdns2tcp/internal/proxy"
)

func TestParseTXTSegmentsErrors(t *testing.T) {
	if _, err := parseTXTSegments([]byte{0x00, 0x01}, 1, "probe.test.example.com"); err == nil {
		t.Fatal("expected error for too-short response")
	}
	mismatchID := make([]byte, 12)
	mismatchID[0], mismatchID[1] = 0xAB, 0xCD
	if _, err := parseTXTSegments(mismatchID, 1, "probe.test.example.com"); err == nil {
		t.Fatal("expected error for ID mismatch")
	}
	// A query reflected back as its own "response": matching ID and RCODE=0
	// but QR=0. It must be rejected, not parsed as an empty answer.
	reflected := make([]byte, 12)
	reflected[0], reflected[1] = 0x00, 0x01
	if _, err := parseTXTSegments(reflected, 1, "probe.test.example.com"); err == nil || !strings.Contains(err.Error(), "not a response") {
		t.Fatalf("expected QR=0 rejection, got %v", err)
	}
	// Build a NXDOMAIN response (QR=1, rcode 3 in low nibble of byte 3).
	bad := make([]byte, 12)
	bad[0], bad[1] = 0x00, 0x01
	bad[2] = 0x80
	bad[3] = 0x03
	if _, err := parseTXTSegments(bad, 1, "probe.test.example.com"); err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Fatalf("expected NXDOMAIN error, got %v", err)
	}
	// TC=1 truncation.
	tc := make([]byte, 12)
	tc[0], tc[1] = 0x00, 0x01
	tc[2] = 0x82
	if _, err := parseTXTSegments(tc, 1, "probe.test.example.com"); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected TC=1 truncation error, got %v", err)
	}
}

// TestParseTXTSegmentsQuestionMatch pins the response-matching hardening on
// the agent's tunnel transport: an answer is only consumed for the exact
// question this exchange asked.  A forwarded resolver that jumbles parallel
// answers otherwise satisfies the 16-bit ID check alone and feeds another
// exchange's payload bytes into this tunnel's byte stream.
func TestParseTXTSegmentsQuestionMatch(t *testing.T) {
	q, err := buildTXTQuery("a.poll.example.test", 7)
	if err != nil {
		t.Fatal(err)
	}
	nameEnd, err := skipDNSName(q, 12)
	if err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 0, 64)
	var hdr [12]byte
	hdr[0], hdr[1] = 0x00, 0x07 // echo ID
	hdr[2] = 0x80               // QR=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	resp = append(resp, hdr[:]...)
	resp = append(resp, q[12:nameEnd+4]...) // echo the question
	resp = append(resp, 0xC0, 0x0C)
	resp = append(resp, 0x00, 16, 0x00, 1, 0, 0, 0, 0)
	resp = append(resp, 0x00, 0x03, 2, 'O', 'K') // RDLEN=3, one TXT string "OK"

	if _, err := parseTXTSegments(resp, 7, "a.poll.example.test"); err != nil {
		t.Fatalf("exact question match: %v", err)
	}
	if _, err := parseTXTSegments(resp, 7, "A.POLL.EXAMPLE.TEST."); err != nil {
		t.Fatalf("case-insensitive question match: %v", err)
	}
	if _, err := parseTXTSegments(resp, 7, "b.poll.example.test"); err == nil || !strings.Contains(err.Error(), "question mismatch") {
		t.Fatalf("want question mismatch error, got %v", err)
	}
	// Reflected query (QR=0) with matching ID must not parse as an answer.
	reflected := append([]byte(nil), q...)
	if _, err := parseTXTSegments(reflected, 7, "a.poll.example.test"); err == nil || !strings.Contains(err.Error(), "not a response") {
		t.Fatalf("want QR=0 rejection, got %v", err)
	}
}

func TestFqdn(t *testing.T) {
	if got := fqdn("example.com"); got != "example.com." {
		t.Fatalf("fqdn missing dot: %q", got)
	}
	if got := fqdn("example.com."); got != "example.com." {
		t.Fatalf("fqdn double-dotted: %q", got)
	}
}

func TestBuildTXTQueryLabelLimit(t *testing.T) {
	if _, err := buildTXTQuery(strings.Repeat("a", 64)+".example.com", 1); err == nil {
		t.Fatal("expected error for 64-char label (>63 limit)")
	}
}

func TestBuildTXTQueryPresentationLengthLimit(t *testing.T) {
	valid := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if _, err := buildTXTQuery(valid, 1); err != nil {
		t.Fatalf("253-byte name rejected: %v", err)
	}
	if _, err := buildTXTQuery(valid+"x", 1); err == nil {
		t.Fatal("254-byte name accepted")
	}
}

// TestExchangeUDPOneShot covers the fallback single-shot UDP path used
// when the persistent udpPool isn't available (e.g. system resolver).
func TestExchangeUDPOneShot(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := make([]byte, 12)
		copy(resp[:2], buf[:n])
		resp[2] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 0)
		_, _ = pc.WriteTo(resp, addr)
	}()
	q, _ := buildTXTQuery("x.example.com", 9)
	resp, err := exchangeUDP(pc.LocalAddr().String(), q, time.Second)
	if err != nil {
		t.Fatalf("exchangeUDP: %v", err)
	}
	if len(resp) < 12 {
		t.Fatal("resp too short")
	}
}

func TestExchangeUDPDialFail(t *testing.T) {
	// Empty addr triggers Dial error.
	if _, err := exchangeUDP("", []byte{0, 0}, 100*time.Millisecond); err == nil {
		t.Fatal("expected dial error")
	}
}

// TestExchangeTCPOneShot covers the fallback single-shot TCP path.
func TestExchangeTCPOneShot(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	q, _ := buildTXTQuery("x.example.com", 3)
	resp, err := exchangeTCP(addr, q, time.Second)
	if err != nil {
		t.Fatalf("exchangeTCP: %v", err)
	}
	if len(resp) < 12 {
		t.Fatal("resp too short")
	}
}

func TestExchangeTCPDialFail(t *testing.T) {
	if _, err := exchangeTCP("127.0.0.1:1", []byte{0, 0}, 100*time.Millisecond); err == nil {
		t.Fatal("expected dial error")
	}
}

func TestUDPPoolExchange(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			resp := make([]byte, 12)
			copy(resp[:2], buf[:2])
			resp[2] = 0x80
			resp[3] = 0x00
			binary.BigEndian.PutUint16(resp[4:6], 0)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0x00)
			var trailer [4]byte
			binary.BigEndian.PutUint16(trailer[0:2], 16)
			binary.BigEndian.PutUint16(trailer[2:4], 1)
			resp = append(resp, trailer[:]...)
			resp = append(resp, 0x00, 0x04)
			resp = append(resp, 0x03, 'O', 'K', '!')
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	pool, err := newUDPPool(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.close()

	q, err := buildTXTQuery("test.example.com", 42)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pool.exchange(q, 2*1000_000_000)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if len(resp) < 12 {
		t.Fatal("response too short")
	}
	gotID := binary.BigEndian.Uint16(resp[:2])
	wantID := binary.BigEndian.Uint16(q[:2])
	if gotID != wantID {
		t.Fatalf("ID mismatch: got %d want %d", gotID, wantID)
	}
}

func TestUDPPoolReconnectAfterSocketClose(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			resp := make([]byte, 12)
			copy(resp[:2], buf[:2])
			resp[2] = 0x80
			resp[3] = 0x00
			binary.BigEndian.PutUint16(resp[4:6], 0)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0x00)
			var trailer [4]byte
			binary.BigEndian.PutUint16(trailer[0:2], 16)
			binary.BigEndian.PutUint16(trailer[2:4], 1)
			resp = append(resp, trailer[:]...)
			resp = append(resp, 0x00, 0x04)
			resp = append(resp, 0x03, 'O', 'K', '!')
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	pool, err := newUDPPool(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.close()

	q, err := buildTXTQuery("test.example.com", 42)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.exchange(q, 2*time.Second); err != nil {
		t.Fatalf("initial exchange: %v", err)
	}

	for _, e := range pool.conns {
		e.mu.Lock()
		conn := e.conn
		e.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	}
	waitUDPPoolClosedEntries(t, pool)

	q, err = buildTXTQuery("test.example.com", 43)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.exchange(q, 2*time.Second); err != nil {
		t.Fatalf("exchange after socket close: %v", err)
	}
}

func waitUDPPoolClosedEntries(t *testing.T, pool *udpPool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		allClosed := true
		for _, e := range pool.conns {
			e.mu.Lock()
			closed := e.closed || e.conn == nil
			e.mu.Unlock()
			allClosed = allClosed && closed
		}
		if allClosed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("UDP pool entries did not observe forced socket close")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPPoolExchangeTimeout(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	pool, err := newUDPPool(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.close()

	q, _ := buildTXTQuery("test.example.com", 99)
	_, err = pool.exchange(q, 50_000_000) // 50ms
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestUDPPoolExchangeClosedPool(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	pool, err := newUDPPool(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	pool.close()

	q, _ := buildTXTQuery("test.example.com", 1)
	_, err = pool.exchange(q, 1_000_000_000)
	if err == nil {
		t.Fatal("expected error from closed pool")
	}
}

func TestUDPPoolExchangeShortQuery(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	pool, err := newUDPPool(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.close()

	_, err = pool.exchange([]byte{0x01}, 1_000_000_000)
	if err == nil {
		t.Fatal("expected error for short query")
	}
}

func TestReserveDNSIDLockedSkipsPendingID(t *testing.T) {
	existing := make(chan []byte, 1)
	ch := make(chan []byte, 1)
	nextID := uint16(41)
	pending := map[uint16]chan []byte{42: existing}

	id, err := dnshelpers.ReserveDNSIDLocked(pending, &nextID, ch)
	if err != nil {
		t.Fatal(err)
	}
	if id != 43 {
		t.Fatalf("reserved id=%d, want 43", id)
	}
	if pending[42] != existing {
		t.Fatal("existing pending id was overwritten")
	}
	dnshelpers.DeletePendingIfOwnedLocked(pending, 42, ch)
	if pending[42] != existing {
		t.Fatal("DeletePendingIfOwnedLocked removed a channel it did not own")
	}
	dnshelpers.DeletePendingIfOwnedLocked(pending, 43, ch)
	if _, ok := pending[43]; ok {
		t.Fatal("owned pending id was not removed")
	}
}

// TestMaxAxchgWritePlaintextBytes checks the plaintext budget against the
// actual axchg wire format. For each transport, it assembles a worst-case
// query (maximum-width seq/nonce, base32-encoded sealed payload at the full
// budget, "x-tcp" label when applicable) and asserts the resulting QNAME fits
// inside the 253-char DNS name limit. The previous test only asserted
// `tcp < udp`, which would have passed a regression that silently shrank
// the budget or one that pushed the assembled query past 253 chars.
func TestMaxAxchgWritePlaintextBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain string
		tcp    bool
	}{
		{"short-udp", "example.com", false},
		{"short-tcp", "example.com", true},
		{"medium-udp", "files.example.com", false},
		{"medium-tcp", "files.example.com", true},
		{"long-udp", strings.Repeat("a", 60) + ".example.com", false},
		{"long-tcp", strings.Repeat("a", 60) + ".example.com", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Worst-case hex widths — same as handleTunnel's startup check.
			raw := maxAxchgWritePlaintextBytes(tc.domain, tc.tcp, 8, 10, 8)
			t.Logf("budget %q tcp=%v: %d plaintext bytes/chunk", tc.domain, tc.tcp, raw)
			if raw < 16 {
				t.Fatalf("budget %d too small to carry useful plaintext", raw)
			}
			got := assembleAxchgQueryLen(fullCIDLabel, tc.domain, tc.tcp, raw)
			if got > 253 {
				t.Fatalf("assembled axchg QNAME %d chars > 253 limit (domain=%q tcp=%v raw=%d)", got, tc.domain, tc.tcp, raw)
			}
		})
	}

	// TCP must yield a strictly smaller budget than UDP for the same
	// domain because the "x-tcp" label adds 6 chars (label + dot).
	if tcp, udp := maxAxchgWritePlaintextBytes("example.com", true, 8, 10, 8), maxAxchgWritePlaintextBytes("example.com", false, 8, 10, 8); tcp >= udp {
		t.Fatalf("tcp %d should be smaller than udp %d (tcp label costs 6 chars)", tcp, udp)
	}

	// Dynamic budget reclaims overhead when seq/nonce are small (typical
	// at the start of a tunnel). With widths 2+2 vs 8+8, the budget
	// should grow by a measurable margin.
	worst := maxAxchgWritePlaintextBytes("example.com", false, 8, 10, 8)
	dyn := maxAxchgWritePlaintextBytes("example.com", false, 2, 4, 2)
	if dyn-worst < 6 {
		t.Fatalf("dynamic budget gain too small: worst=%d dyn=%d (expected ≥+6 bytes)", worst, dyn)
	}
}

// TestAxchgBudgetWireLabelWidths pins the compact-wire (v4) budget gain: a
// slot label costs 3 QNAME chars instead of the 16-hex cid, freeing 13
// QNAME chars. Those chars hold base32 ciphertext (5 bits/char), so the
// plaintext gain is floor(13*5/8) = 8 bytes/round (87→95 at
// files.melforze.ru) — and the enlarged QNAME still fits 253 chars.
func TestAxchgBudgetWireLabelWidths(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain string
		tcp    bool
	}{{"short-udp", "example.com", false}, {"short-tcp", "example.com", true}} {
		t.Run(tc.name, func(t *testing.T) {
			full := maxAxchgWriteWithReserve(tc.domain, tc.tcp, 8, 10, 8, 0, fullCIDLabel)
			slot := maxAxchgWriteWithReserve(tc.domain, tc.tcp, 8, 10, 8, 0, gproxy.WireSlotLabelLen)
			if slot-full != 8 {
				t.Fatalf("slot plaintext gain=%d, want 8 (= floor(13 QNAME chars * 5/8)); full=%d slot=%d", slot-full, full, slot)
			}
			if got := assembleAxchgQueryLen(gproxy.WireSlotLabelLen, tc.domain, tc.tcp, slot); got > 253 {
				t.Fatalf("slot-wire QNAME %d chars > 253 limit (domain=%q tcp=%v raw=%d)", got, tc.domain, tc.tcp, slot)
			}
			// A tunnel on the legacy wire must not see its budget change.
			if dedup := maxAxchgWriteWithReserve(tc.domain, tc.tcp, 8, 10, 8, 0, fullCIDLabel); dedup != full {
				t.Fatalf("legacy budget drifted: %d != %d", dedup, full)
			}
		})
	}
}

// TestMaxAxchgWritePlaintextBytesRefusesLongDomains pins the contract that a
// domain too long to fit any useful payload yields a budget below the 16-byte
// floor handleTunnel enforces, so the agent fails loudly instead of issuing
// queries that overflow the 253-char QNAME and trigger server FORMERR.
func TestMaxAxchgWritePlaintextBytesRefusesLongDomains(t *testing.T) {
	tooLong := strings.Repeat("a", 200) + ".example.com"
	if raw := maxAxchgWritePlaintextBytes(tooLong, false, 8, 10, 8); raw >= 16 {
		t.Fatalf("expected refusal-grade budget for 212-char domain, got %d", raw)
	}
}

// assembleAxchgQueryLen mimics the wire-format encoding agentExchange uses:
// cid . writeSeq . [base32 data labels] . [x-tcp] . readNonce . smac . axchg
// . domain. It returns the total QNAME char count for a worst-case payload
// of `raw` plaintext bytes (raw + 16-byte AES-GCM tag, base32 expansion,
// split into 63-char labels). cidLen is the tunnel-identity label width:
// 16 for the legacy cid, gproxy.WireSlotLabelLen on the compact (v4) wire.
func assembleAxchgQueryLen(cidLen int, domain string, tcp bool, raw int) int {
	const (
		seqMaxLen  = 8 // hex chars, capped at uint32 in practice
		nonceLen   = 8
		ackLen     = 10 // a- + 8 hex chars
		smacLen    = 7
		cmdLen     = 5 // "axchg"
		labelLimit = 63
	)
	sealedBytes := raw + 16
	// base32 (no padding) expansion: ceil(8/5).
	encChars := (sealedBytes*8 + 4) / 5
	dataLabels := (encChars + labelLimit - 1) / labelLimit
	total := cidLen + seqMaxLen + encChars + ackLen + nonceLen + smacLen + cmdLen + len(domain)
	if tcp {
		total += len(gproxy.AxchgTCPMarker)
	}
	// Dots: between every adjacent label. Labels = 2 (cid,seq) + dataLabels
	// + (1 if tcp) + 4 (ack, nonce, smac, axchg) + 1 (domain).
	labels := 2 + dataLabels + 4 + 1
	if tcp {
		labels++
	}
	total += labels - 1
	return total
}

// fakeTCPDNS spins up a TCP listener that speaks DNS-over-TCP framing and
// echoes a minimal TXT response with one segment "OK". It mimics the
// authoritative-server side just enough for the pool to exercise.
func fakeTCPDNS(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var prefix [2]byte
					if _, err := io.ReadFull(conn, prefix[:]); err != nil {
						return
					}
					rlen := int(binary.BigEndian.Uint16(prefix[:]))
					buf := make([]byte, rlen)
					if _, err := io.ReadFull(conn, buf); err != nil {
						return
					}
					id := buf[:2]
					// Echo the question section like a real resolver response:
					// strict parsers match answers against the question, so a
					// QDCOUNT=0 stub is not a realistic response shape.
					nameEnd := 12
					for nameEnd < len(buf) && buf[nameEnd] != 0 {
						nameEnd += 1 + int(buf[nameEnd])
					}
					qEnd := nameEnd + 1 + 4
					resp := make([]byte, 0, 64)
					resp = append(resp, id...)
					resp = append(resp, 0x80, 0x00) // QR=1, AA=0 (recursive-style)
					if qEnd <= len(buf) {
						resp = append(resp, 0x00, 0x01) // qdcount
					} else {
						resp = append(resp, 0x00, 0x00) // qdcount
					}
					resp = append(resp, 0x00, 0x01) // ancount
					resp = append(resp, 0x00, 0x00) // ns
					resp = append(resp, 0x00, 0x00) // ar
					if qEnd <= len(buf) {
						resp = append(resp, buf[12:qEnd]...) // echo question
					}
					resp = append(resp, 0xC0, 0x0C) // answer name: pointer to question
					resp = append(resp, 0x00, 16)   // TYPE=TXT
					resp = append(resp, 0x00, 1)    // CLASS=IN
					resp = append(resp, 0, 0, 0, 0) // TTL
					resp = append(resp, 0x00, 4)    // RDLEN
					resp = append(resp, 3, 'O', 'K', '!')
					var out [2]byte
					binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
					if _, err := conn.Write(out[:]); err != nil {
						return
					}
					if _, err := conn.Write(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	stop = func() {
		_ = ln.Close()
		close(done)
	}
	return ln.Addr().String(), stop
}

func TestTCPPoolExchange(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	pool := newTCPPool(addr)
	defer pool.close()
	q, err := buildTXTQuery("test.example.com", 1234)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pool.exchange(q, 2*time.Second)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got, want := binary.BigEndian.Uint16(resp[:2]), binary.BigEndian.Uint16(q[:2]); got != want {
		t.Fatalf("DNS ID mismatch: got %d want %d", got, want)
	}
}

func TestTCPPoolCloseWaitsAndPreventsRedial(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	pool := newTCPPool(addr)
	q, _ := buildTXTQuery("test.example.com", 1)
	if _, err := pool.exchange(q, time.Second); err != nil {
		t.Fatal(err)
	}
	pool.close()
	q2, _ := buildTXTQuery("test.example.com", 2)
	if _, err := pool.exchange(q2, time.Second); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("exchange after close error=%v", err)
	}
	pool.close()
}

func TestProbeAuthoritativeRejectsRecursiveStyleResponse(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	r := newTxtResolver(config{
		dnsServer: host,
		dnsPort:   port,
		tcp:       true,
		retries:   1,
	})
	defer r.close()
	authoritative, err := r.probeAuthoritative("encoding.test.example.com")
	if err != nil {
		t.Fatalf("probeAuthoritative: %v", err)
	}
	if authoritative {
		t.Fatal("response without AA was misclassified as direct authoritative DNS")
	}
}

// TestTCPPoolMultiplexedIDs runs concurrent exchanges and verifies each gets
// back the ID assigned by the pool, proving the pending-by-ID dispatch in
// readLoop.
func TestTCPPoolMultiplexedIDs(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	pool := newTCPPool(addr)
	defer pool.close()
	const N = 50
	var wg sync.WaitGroup
	errs := make([]error, N)
	for i := range N {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q, err := buildTXTQuery("test.example.com", uint16(i+100))
			if err != nil {
				errs[i] = err
				return
			}
			resp, err := pool.exchange(q, 2*time.Second)
			if err != nil {
				errs[i] = err
				return
			}
			if got, want := binary.BigEndian.Uint16(resp[:2]), binary.BigEndian.Uint16(q[:2]); got != want {
				errs[i] = fmt.Errorf("id mismatch: got %d want %d", got, want)
			}
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("exchange %d: %v", i, e)
		}
	}
}

// TestTCPPoolReconnect kills the underlying TCP socket of every conn entry
// and confirms a subsequent exchange transparently redials and succeeds.
func TestTCPPoolReconnect(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	pool := newTCPPool(addr)
	defer pool.close()

	// First exchange opens the conn.
	q, _ := buildTXTQuery("a.example.com", 1)
	if _, err := pool.exchange(q, 2*time.Second); err != nil {
		t.Fatalf("first exchange: %v", err)
	}

	// Force-close both pool conns. The next exchange must redial.
	for _, e := range pool.conns {
		e.mu.Lock()
		if e.conn != nil {
			_ = e.conn.Close()
		}
		e.mu.Unlock()
	}
	// Give readLoop a moment to observe the close and mark the entry.
	time.Sleep(50 * time.Millisecond)

	q2, _ := buildTXTQuery("b.example.com", 2)
	if _, err := pool.exchange(q2, 2*time.Second); err != nil {
		t.Fatalf("post-reconnect exchange: %v", err)
	}
}

func TestOldTCPReadLoopCannotDrainNewGenerationPending(t *testing.T) {
	pool := newTCPPool("scripted")
	pool.conns = pool.conns[:1]
	firstClient, firstServer := net.Pipe()
	secondClient, secondServer := net.Pipe()
	dials := make(chan net.Conn, 2)
	dials <- firstClient
	dials <- secondClient
	pool.dial = func(string, time.Duration) (net.Conn, error) { return <-dials, nil }
	firstRead := make(chan struct{})
	go func() {
		defer firstServer.Close()
		var prefix [2]byte
		if _, err := io.ReadFull(firstServer, prefix[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(prefix[:]))
		if _, err := io.ReadFull(firstServer, body); err == nil {
			close(firstRead)
		}
		_, _ = io.Copy(io.Discard, firstServer)
	}()
	go func() {
		defer secondServer.Close()
		var prefix [2]byte
		if _, err := io.ReadFull(secondServer, prefix[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(prefix[:]))
		if _, err := io.ReadFull(secondServer, body); err != nil {
			return
		}
		binary.BigEndian.PutUint16(prefix[:], uint16(len(body)))
		_ = writeAll(secondServer, prefix[:])
		_ = writeAll(secondServer, body)
	}()
	firstResult := make(chan error, 1)
	q1, _ := buildTXTQuery("old.example.com", 1)
	go func() {
		_, err := pool.exchange(q1, time.Second)
		firstResult <- err
	}()
	<-firstRead
	entry := pool.conns[0]
	entry.mu.Lock()
	entry.closed = true
	entry.mu.Unlock()
	q2, _ := buildTXTQuery("new.example.com", 2)
	resp, err := pool.exchange(q2, time.Second)
	if err != nil || len(resp) < 2 {
		t.Fatalf("new generation exchange resp=%v err=%v", resp, err)
	}
	if err := <-firstResult; err == nil {
		t.Fatal("old generation exchange unexpectedly succeeded")
	}
	pool.close()
}

// TestTCPPoolTimeoutRetriesOnlyOnSocketFailure pins the pool-level retry
// policy: a timed-out exchange is one full deadline of evidence that the
// answer is lost — surfacing it without a re-pick keeps the cost of a loss at
// one deadline (and feeds honest timings to the RTO estimator), while a dead
// socket still falls through to the second conn.
func TestTCPPoolTimeoutRetriesOnlyOnSocketFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		killSocket bool
		wantSeen   int
	}{
		{name: "timeout is not retried", killSocket: false, wantSeen: 1},
		{name: "dead socket is retried", killSocket: true, wantSeen: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTCPPool("scripted")
			defer pool.close()
			var seen atomic.Int32
			dials := make(chan net.Conn, len(pool.conns))
			for i := 0; i < cap(dials); i++ {
				client, server := net.Pipe()
				dials <- client
				go func() {
					defer server.Close()
					var prefix [2]byte
					if _, err := io.ReadFull(server, prefix[:]); err != nil {
						return
					}
					body := make([]byte, binary.BigEndian.Uint16(prefix[:]))
					if _, err := io.ReadFull(server, body); err != nil {
						return
					}
					seen.Add(1)
					if tc.killSocket {
						return // socket dies right after the query: conn-class failure
					}
					// Never answer: the query deadline expires (loss).
					_, _ = io.Copy(io.Discard, server)
				}()
			}
			pool.dial = func(string, time.Duration) (net.Conn, error) { return <-dials, nil }

			q, _ := buildTXTQuery("pool.example.com", 1)
			_, err := pool.exchange(q, 150*time.Millisecond)
			if err == nil {
				t.Fatal("expected exchange error")
			}
			// The kill-socket subtest proves the re-pick is gone only if the
			// timeout case is also single-shot: distinguish by error class.
			if !tc.killSocket && !strings.Contains(err.Error(), "exchange timeout") {
				t.Fatalf("want timeout error, got %v", err)
			}
			if got := seen.Load(); got != int32(tc.wantSeen) {
				t.Fatalf("queries served=%d, want %d (err=%v)", got, tc.wantSeen, err)
			}
		})
	}
}

func TestSkipDNSNameBranches(t *testing.T) {
	// Pointer form (top two bits set) — should consume 2 bytes and return.
	pointed := []byte{0xC0, 0x0C}
	if pos, err := skipDNSName(pointed, 0); err != nil || pos != 2 {
		t.Fatalf("pointer form: pos=%d err=%v", pos, err)
	}
	// Truncated label (length byte says 10 but only 2 bytes follow).
	truncated := []byte{0x0A, 'a', 'b'}
	if _, err := skipDNSName(truncated, 0); err == nil {
		t.Fatal("expected error for truncated label")
	}
	// Invalid length-byte top bits (0x80 / 0x40 alone).
	invalid := []byte{0x80, 0x00}
	if _, err := skipDNSName(invalid, 0); err == nil {
		t.Fatal("expected error for invalid label length byte")
	}
}
