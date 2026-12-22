package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gdns2tcp/internal/dnshelpers"
)

func TestBuildTXTQueryPresentationLengthLimit(t *testing.T) {
	valid := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if _, err := buildTXTQuery(valid, 1); err != nil {
		t.Fatalf("253-byte name rejected: %v", err)
	}
	if _, err := buildTXTQuery(valid+"x", 1); err == nil {
		t.Fatal("254-byte name accepted")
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

func TestFQDN(t *testing.T) {
	if got := fqdn("example.com"); got != "example.com." {
		t.Fatalf("fqdn missing trailing dot: %q", got)
	}
	if got := fqdn("example.com."); got != "example.com." {
		t.Fatalf("fqdn double-dotted: %q", got)
	}
}

// fakeTCPDNS serves DNS-over-TCP framed TXT="OK" responses. Enough for
// the pool exchange path to round-trip.
func fakeTCPDNS(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
					req := append([]byte(nil), buf...)
					resp := makeTXTResp(req, "OK")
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
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// makeTXTResp builds a QR=1 TXT answer for query q, echoing its question
// section the way real resolvers do — strict parsers match answers against
// the question, so a QDCOUNT=0 stub is not a realistic response shape.
// TestParseTXTResponseQuestionMatch pins the response-matching hardening: a
// response is only accepted for the exact question that was asked.  A
// forwarding resolver that jumbles parallel answers, or a reflected query
// (QR=0), satisfies the 16-bit ID check alone — without the QNAME check those
// substituted bytes reached the transfer and were caught only by the final
// file HMAC after the whole download had been wasted.
func TestParseTXTResponseQuestionMatch(t *testing.T) {
	q, err := buildTXTQuery("real.example.test", 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	resp := makeTXTResp(q, "payload")

	// Exact match (and DNS case/trailing-dot insensitivity) is accepted.
	for _, want := range []string{"real.example.test", "REAL.EXAMPLE.TEST", "Real.Example.Test.", "real.example.test."} {
		if _, err := parseTXTResponse(resp, 0x1234, want); err != nil {
			t.Fatalf("parse with question %q: %v", want, err)
		}
	}

	// Answer to a different question (same ID): rejected, even though the
	// payload length is identical.
	if _, err := parseTXTResponse(resp, 0x1234, "other.example.test"); err == nil || !strings.Contains(err.Error(), "question mismatch") {
		t.Fatalf("want question mismatch error, got %v", err)
	}

	// A reflected query delivered as its own answer: QR=0 -> rejected.
	reflected := append([]byte(nil), q...)
	if _, err := parseTXTResponse(reflected, 0x1234, "real.example.test"); err == nil || !strings.Contains(err.Error(), "not a response") {
		t.Fatalf("want QR=0 rejection, got %v", err)
	}

	// A response with no question section is not a valid answer shape.
	noQuestion := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(noQuestion[4:6], 0)
	if _, err := parseTXTResponse(noQuestion, 0x1234, "real.example.test"); err == nil || !strings.Contains(err.Error(), "no question section") {
		t.Fatalf("want missing-question rejection, got %v", err)
	}

	// Empty expected name is never matched.
	if _, err := parseTXTResponse(resp, 0x1234, ""); err == nil {
		t.Fatal("empty expected question name must be rejected")
	}
}

func makeTXTResp(q []byte, payload string) []byte {
	id := binary.BigEndian.Uint16(q)
	resp := make([]byte, 0, 64)
	// header: ID, QR=1, QDCOUNT=1, ANCOUNT=1
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x80
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	resp = append(resp, hdr[:]...)
	if nameEnd, err := skipDNSName(q, 12); err == nil && nameEnd+4 <= len(q) {
		resp = append(resp, q[12:nameEnd+4]...) // echo question section
	}
	// answer name: pointer to the question, TYPE=TXT, CLASS=IN, TTL=0
	resp = append(resp, 0xC0, 0x0C)
	resp = append(resp, 0x00, 16, 0x00, 1, 0, 0, 0, 0)
	rdlen := 1 + len(payload)
	resp = append(resp, byte(rdlen>>8), byte(rdlen))
	resp = append(resp, byte(len(payload)))
	resp = append(resp, payload...)
	return resp
}

func TestTCPPoolExchange(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	pool := newTCPPool(addr)
	defer pool.close()
	q, err := buildTXTQuery("x.example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pool.exchange(q, 2*time.Second)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if len(resp) < 12 {
		t.Fatalf("resp too short: %d", len(resp))
	}
	// ID should be the one the pool assigned (overwritten in q[:2]).
	if binary.BigEndian.Uint16(resp[:2]) == 0 {
		t.Fatal("id=0 leaked into resp")
	}
}

func TestFileResolverCloseWaitsAndRejectsFurtherExchange(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &txtResolver{server: host, port: port, retries: 1, useTCP: true, timeout: time.Second}
	if _, err := resolver.query("x.example.com"); err != nil {
		t.Fatal(err)
	}
	resolver.close()
	if _, err := resolver.query("x.example.com"); !errors.Is(err, errResolverClosed) {
		t.Fatalf("query after close error=%v, want %v", err, errResolverClosed)
	}
	resolver.close()
}

func TestFileTCPEntryBlackHoleAndWriteFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()
	pool := newTCPPool(ln.Addr().String())
	entry := pool.conns[0]
	for i := 0; i < tcpPoolBlackHoleThreshold; i++ {
		q, _ := buildTXTQuery("silent.example.com", uint16(i+1))
		if _, err := entry.exchange(q, 20*time.Millisecond); err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("black-hole exchange %d error=%v", i, err)
		}
	}
	entry.mu.Lock()
	closed := entry.closed && entry.conn == nil && entry.timeoutCount == 0
	entry.mu.Unlock()
	if !closed {
		t.Fatal("black-hole threshold did not close the TCP connection")
	}
	pool.close()
	_ = ln.Close()
	<-serverDone

	badPool := newTCPPool("unused")
	badEntry := badPool.conns[0]
	client, peer := net.Pipe()
	_ = peer.Close()
	badEntry.mu.Lock()
	badEntry.conn = client
	badEntry.closed = false
	badEntry.mu.Unlock()
	q, _ := buildTXTQuery("write-error.example.com", 1)
	if _, err := badEntry.exchange(q, time.Second); err == nil {
		t.Fatal("closed pipe write succeeded")
	}
	badPool.close()
}

func TestFileTCPEntryClosedAndMalformedFrameBranches(t *testing.T) {
	pool := newTCPPool("unused")
	pool.close()
	entry := pool.conns[0]
	entry.mu.Lock()
	err := entry.ensureLocked(time.Millisecond)
	entry.mu.Unlock()
	if !errors.Is(err, errResolverClosed) {
		t.Fatalf("ensure after close error=%v", err)
	}
	var nilPool *tcpPool
	nilPool.close()

	parent := newTCPPool("unused")
	e := parent.conns[0]
	client, peer := net.Pipe()
	e.mu.Lock()
	e.conn = client
	e.closed = false
	parent.wg.Add(1)
	e.mu.Unlock()
	go e.readLoop(client)
	if _, err := peer.Write([]byte{0, 1}); err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
	parent.close()
}

func TestTCPPoolExchangeDialFail(t *testing.T) {
	pool := newTCPPool("127.0.0.1:1") // port 1 is reserved / usually refused
	q, _ := buildTXTQuery("x.example.com", 1)
	if _, err := pool.exchange(q, 100*time.Millisecond); err == nil {
		t.Fatal("expected dial error, got nil")
	}
}

func TestTCPPoolExchangeShortQuery(t *testing.T) {
	pool := newTCPPool("127.0.0.1:1")
	if _, err := pool.exchange([]byte{0x01}, 50*time.Millisecond); err == nil {
		t.Fatal("expected short-query error")
	}
}

func TestDialTCPConnRefused(t *testing.T) {
	if _, err := dialTCPConn("127.0.0.1:1", 100*time.Millisecond); err == nil {
		t.Fatal("expected refused")
	}
}

// txtResponseWithPayload builds a NOERROR TXT reply to query with a single
// TXT RR carrying payload (split into <=255-byte character-strings) and,
// regardless of size, WITHOUT the TC bit — the exact Finding 6 shape: a
// server that ignores the client's EDNS0 advertisement.
func txtResponseWithPayload(query []byte, payload []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("query too short")
	}
	// Locate the end of the question section: walk the QNAME at offset 12,
	// then type(2) + class(2).
	nameEnd, err := skipDNSName(query, 12)
	if err != nil {
		return nil, err
	}
	qEnd := nameEnd + 4
	if qEnd > len(query) {
		return nil, errors.New("query missing question section")
	}

	var rdata []byte
	for i := 0; i < len(payload); i += 255 {
		end := i + 255
		if end > len(payload) {
			end = len(payload)
		}
		rdata = append(rdata, byte(end-i))
		rdata = append(rdata, payload[i:end]...)
	}

	resp := make([]byte, 0, qEnd+2+10+len(rdata))
	resp = append(resp, query[:2]...)           // echo the transaction ID
	resp = append(resp, 0x84, 0x00)             // flags: QR=1, AA=1, TC=0
	resp = append(resp, 0x00, 0x01)             // QDCOUNT=1
	resp = append(resp, 0x00, 0x01)             // ANCOUNT=1
	resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
	resp = append(resp, query[12:qEnd]...)      // echo the question section
	resp = append(resp, 0xC0, 0x0C)             // answer name: pointer to offset 12
	resp = append(resp, 0x00, 0x10)             // type TXT
	resp = append(resp, 0x00, 0x01)             // class IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x00) // TTL 0
	resp = append(resp, byte(len(rdata)>>8), byte(len(rdata)))
	resp = append(resp, rdata...)
	return resp, nil
}

func oversizedTXTResponse(query []byte, payloadLen int) ([]byte, error) {
	return txtResponseWithPayload(query, bytes.Repeat([]byte{'A'}, payloadLen))
}

// TestExchangeUDPReadsFullDatagram covers Finding 6: a server that ignores
// the client's EDNS0 advertisement answers with a datagram larger than 4096
// bytes and WITHOUT the TC bit. The UDP read buffer must cover the whole
// datagram — the old fixed 4096-byte buffer silently cut it mid-record and
// the parser failed with "truncated RDATA" although no truncation happened.
func TestExchangeUDPReadsFullDatagram(t *testing.T) {
	const payloadLen = 5000
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp, err := oversizedTXTResponse(buf[:n], payloadLen)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(resp, addr); err != nil {
				return
			}
		}
	}()

	q, err := buildTXTQuery("big.example.test", 4242)
	if err != nil {
		t.Fatal(err)
	}
	pool := newUDPPool(pc.LocalAddr().String())
	defer pool.close()
	respBytes, release, err := pool.exchange(q, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	got, err := parseTXTResponse(respBytes, 4242, "big.example.test")
	if err != nil {
		t.Fatalf("parseTXTResponse: %v", err)
	}
	if len(got) != payloadLen {
		t.Fatalf("payload length = %d, want %d", len(got), payloadLen)
	}
	if got != strings.Repeat("A", payloadLen) {
		t.Fatal("payload corrupted")
	}
}

// TestUDPPoolTimeoutDoesNotPoisonNextExchange pins the OPT-003 pool
// semantics: a socket whose exchange timed out is discarded, never reused.
// The first query's answer arrives late — after the client deadline — and
// carries the first query's DNS ID. If the pool handed the timed-out socket
// back to the next exchange, that stale datagram would be read as the
// second query's response and rejected only by the ID check; the test uses
// different IDs for the two queries so both defenses are observable.
func TestUDPPoolTimeoutDoesNotPoisonNextExchange(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	const clientTimeout = 150 * time.Millisecond
	const lateID = 0x1C5C
	var lateOnce sync.Once
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func(addr net.Addr, q []byte) {
				id := binary.BigEndian.Uint16(q[:2])
				if id == lateID {
					lateOnce.Do(func() {
						// Answer only after the client has already
						// given up on this exchange.
						time.Sleep(6 * clientTimeout)
					})
				}
				resp, err := txtResponseWithPayload(q, []byte("txt-answer"))
				if err != nil {
					return
				}
				_, _ = server.WriteTo(resp, addr)
			}(addr, q)
		}
	}()

	pool := newUDPPool(server.LocalAddr().String())
	defer pool.close()

	q1, err := buildTXTQuery("late.example.test", lateID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pool.exchange(q1, clientTimeout); err == nil {
		t.Fatal("first exchange should have timed out")
	}

	// The late answer for q1 may land at any moment from here on. The
	// second exchange must receive its own prompt answer on a fresh socket.
	q2, err := buildTXTQuery("fresh.example.test", 0x2C5C)
	if err != nil {
		t.Fatal(err)
	}
	resp, release, err := pool.exchange(q2, 3*time.Second)
	if err != nil {
		t.Fatalf("second exchange after a timed-out one: %v", err)
	}
	value, err := parseTXTResponse(resp, 0x2C5C, "fresh.example.test")
	release()
	if err != nil {
		t.Fatalf("parse second response: %v", err)
	}
	if value != "txt-answer" {
		t.Fatalf("second exchange payload = %q, want %q", value, "txt-answer")
	}
}

// TestUDPPoolSocketReuseAndClose pins the OPT-003 pool lifecycle: a
// successful exchange returns its socket to the idle list (no re-dial on
// the next exchange), close() drains idle sockets, a socket checked out
// during close is closed by release, and exchanges after close fail with
// errResolverClosed.
func TestUDPPoolSocketReuseAndClose(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			if resp, err := txtResponseWithPayload(q, []byte("ok")); err == nil {
				_, _ = server.WriteTo(resp, addr)
			}
		}
	}()

	pool := newUDPPool(server.LocalAddr().String())
	q, err := buildTXTQuery("reuse.example.test", 4242)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		resp, release, err := pool.exchange(q, 2*time.Second)
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if _, err := parseTXTResponse(resp, 4242, "reuse.example.test"); err != nil {
			t.Fatalf("exchange %d parse: %v", i, err)
		}
		release()
	}
	pool.mu.Lock()
	idle := len(pool.idle)
	pool.mu.Unlock()
	if idle != 1 {
		t.Fatalf("idle sockets after three exchanges = %d, want 1 (socket reuse)", idle)
	}

	conn, err := pool.acquire(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pool.close()
	pool.release(conn)
	pool.mu.Lock()
	closed, idleAfter := pool.closed, len(pool.idle)
	pool.mu.Unlock()
	if !closed || idleAfter != 0 {
		t.Fatalf("after close: closed=%v idle=%d", closed, idleAfter)
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("checked-out socket must be closed by release after pool close")
	}
	if _, _, err := pool.exchange(q, time.Second); !errors.Is(err, errResolverClosed) {
		t.Fatalf("exchange after close: want errResolverClosed, got %v", err)
	}
}

// TestUDPPoolExchangeErrorDiscardsSocket pins the discard-on-error
// semantics: an exchange against a dead endpoint fails and leaves the
// pool idle list empty (the poisoned socket is never reused).
func TestUDPPoolExchangeErrorDiscardsSocket(t *testing.T) {
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.LocalAddr().String()
	_ = dead.Close()

	pool := newUDPPool(deadAddr)
	q, err := buildTXTQuery("dead.example.test", 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pool.exchange(q, 500*time.Millisecond); err == nil {
		t.Fatal("exchange against a closed endpoint should fail")
	}
	pool.mu.Lock()
	idle := len(pool.idle)
	pool.mu.Unlock()
	if idle != 0 {
		t.Fatalf("failed socket should be discarded, idle=%d", idle)
	}
}

// TestResolverQueryFallsBackToTCPOnTruncatedUDP covers efficiency idea №3:
// a mid-transfer TC=1 UDP reply (recursive-resolver reply caps like
// unbound's max-udp-size) must be retried over DNS-over-TCP instead of
// failing the whole transfer.
func TestResolverQueryFallsBackToTCPOnTruncatedUDP(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	port := strconv.Itoa(tcpLn.Addr().(*net.TCPAddr).Port)
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()

	// UDP: every query answered with TC=1 and zero answers — the resolver
	// must not surface that as a transfer failure.
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte{}, buf[:n]...)
			resp[2] |= 0x80 // QR
			resp[2] |= 0x02 // TC
			resp[6], resp[7] = 0, 0
			_, _ = udpPC.WriteTo(resp, addr)
		}
	}()

	// TCP: framed DNS reply carrying the real TXT payload.
	go func() {
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var prefix [2]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return
		}
		qlen := int(binary.BigEndian.Uint16(prefix[:]))
		q := make([]byte, qlen)
		if _, err := io.ReadFull(conn, q); err != nil {
			return
		}
		resp, err := txtResponseWithPayload(q, []byte("hello-via-tcp"))
		if err != nil {
			return
		}
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
		copy(frame[2:], resp)
		_, _ = conn.Write(frame)
	}()

	r := &txtResolver{server: "127.0.0.1", port: port, retries: 1, timeout: 2 * time.Second}
	defer r.close()
	got, err := r.query("lookup.example.test")
	if err != nil {
		t.Fatalf("query with TC fallback: %v", err)
	}
	if got != "hello-via-tcp" {
		t.Fatalf("payload = %q, want %q", got, "hello-via-tcp")
	}
}
