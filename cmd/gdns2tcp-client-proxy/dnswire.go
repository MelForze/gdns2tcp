package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gdns2tcp/internal/dnshelpers"
	gproxy "gdns2tcp/internal/proxy"
)

const dnsTypeTXT uint16 = 16

var errDNSResponseTruncated = errors.New("DNS response truncated (TC=1)")

// ednsUDPBufferSize is the EDNS0 buffer advertised on outgoing queries.
// The proxy assumes a direct agent→server DNS path — pick 8 KB so a
// single aread/axchg response can carry ~28 base64 chunks in one UDP
// datagram. If you tunnel through a 4 KB-capped resolver, use -tcp.
const ednsUDPBufferSize uint16 = 8192

// C1 ADDITIONAL-section uplink lives in internal/proxy/extra_uplink.go —
// the agent and the server share one framing ([u16be len][ciphertext] carved
// into ≤254-byte character-strings).

var rcodeNames = map[byte]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}

func fqdn(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func randomDNSID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	id := binary.BigEndian.Uint16(b[:])
	if id == 0 {
		id = 1
	}
	return id
}

// dnsQueryPool recycles DNS query buffers. Each axchg round-trip
// allocates one ~250-byte buffer; with 96 workers × thousands qps the
// GC pressure adds up. Reusing a pool of buffers cuts ~MB/s worth of
// allocations on bulk transfers.
var dnsQueryPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 280)
		return &b
	},
}

// getDNSQueryBuf returns a pooled []byte (length 0, cap ≥ 280). Pair
// with putDNSQueryBuf after pool.exchange returns.
func getDNSQueryBuf() *[]byte {
	bp := dnsQueryPool.Get().(*[]byte)
	*bp = (*bp)[:0]
	return bp
}

func putDNSQueryBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	// Drop oversized buffers (oddball long-domain queries) so the pool
	// doesn't accumulate large slices.
	if cap(*bp) > 1024 {
		return
	}
	dnsQueryPool.Put(bp)
}

func buildTXTQuery(name string, id uint16) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	buf := make([]byte, 0, 64+len(name))
	return buildTXTQueryInto(buf, name, id)
}

// buildTXTQueryInto writes the DNS query into the given pre-allocated
// buffer (extended with append). Returns the resulting slice (which may
// have a different backing array if buf grew). Caller passes a pooled
// buffer from getDNSQueryBuf when on the hot path.
func buildTXTQueryInto(buf []byte, name string, id uint16) ([]byte, error) {
	return buildTXTQueryARCount(buf, name, id, 1)
}

// buildTXTQueryExtraInto is buildTXTQueryInto plus ONE useful TXT record in
// the ADDITIONAL section beside the EDNS OPT (C1 uplink): extraChunks are
// the sealed awrite ciphertexts of the run, framed by the shared
// gproxy.EncodeExtraUplinkFrames. The record's owner name is a 2-byte
// compression pointer to the question name, so the only added wire cost is
// the bundle itself. Passing no chunks builds a plain query.
func buildTXTQueryExtraInto(buf []byte, name string, id uint16, extraChunks [][]byte) ([]byte, error) {
	if len(extraChunks) == 0 {
		return buildTXTQueryARCount(buf, name, id, 1)
	}
	strs, err := gproxy.EncodeExtraUplinkFrames(extraChunks)
	if err != nil {
		return nil, err
	}
	rdlen := 0
	for _, s := range strs {
		rdlen += 1 + len(s)
	}
	q, err := buildTXTQueryARCount(buf, name, id, 2)
	if err != nil {
		return nil, err
	}
	// RR: name=0xC00C compression pointer -> question, type TXT, class IN, TTL 0.
	rr := make([]byte, 0, 16+rdlen)
	rr = append(rr, 0xC0, 0x0C)
	rr = append(rr, 0, 16, 0, 1, 0, 0, 0, 0)
	rr = append(rr, byte(rdlen>>8), byte(rdlen))
	for _, s := range strs {
		rr = append(rr, byte(len(s)))
		rr = append(rr, s...)
	}
	return append(q, rr...), nil
}

// buildTXTQueryARCount is buildTXTQueryInto with an explicit ARCOUNT: 1 for
// the lone EDNS OPT record, 2 when a useful ADDITIONAL record rides along.
func buildTXTQueryARCount(buf []byte, name string, id uint16, arcount uint16) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return nil, fmt.Errorf("DNS name too long: %d bytes", len(name))
	}
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x01
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[10:12], arcount)
	buf = append(buf, hdr[:]...)
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("DNS label too long: %d", len(label))
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	var trailer [4]byte
	binary.BigEndian.PutUint16(trailer[0:2], dnsTypeTXT)
	binary.BigEndian.PutUint16(trailer[2:4], 1)
	buf = append(buf, trailer[:]...)
	var opt [11]byte
	binary.BigEndian.PutUint16(opt[1:3], 41)
	binary.BigEndian.PutUint16(opt[3:5], ednsUDPBufferSize)
	buf = append(buf, opt[:]...)
	return buf, nil
}

// parseTXTSegments preserves the character-string boundaries so apoll's
// "OPEN <cid> <target>" and aread's "DATA <seq>" marker stay distinct from
// the payload chunks that follow.  The response is validated against the
// query it answers — transaction ID, QR bit and the question section — so a
// forwarding resolver that jumbles parallel answers cannot feed another
// query's payload into this tunnel exchange (only the 16-bit ID would
// otherwise distinguish them).
func parseTXTSegments(resp []byte, expectID uint16, expectName string) ([]string, error) {
	segs, _, err := parseTXTSegmentsExtra(resp, expectID, expectName)
	return segs, err
}

// parseTXTSegmentsExtra is parseTXTSegments plus the section walk the plain
// parser never did (C1 contract: "ARCOUNT/Extra of the response is not read
// today — add it"): authority and additional RRs are traversed and their TXT
// character-strings returned. The tunnel deliberately does NOT feed them
// into the read stream — uplink is C1's only direction here, and downlink
// data is carried, ordered and AEAD-authenticated in ANSWER alone — but a
// response can now be inspected end-to-end and a future downlink-in-Extra
// speaker has a parser to build on. The trailing walk is LENIENT on purpose:
// a forwarding resolver that mangles what it appends must not cost the round
// (the validated payload is the ANSWER section).
func parseTXTSegmentsExtra(resp []byte, expectID uint16, expectName string) ([]string, []string, error) {
	if len(resp) < 12 {
		return nil, nil, errors.New("DNS response too short")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectID {
		return nil, nil, errors.New("DNS ID mismatch")
	}
	if resp[2]&0x80 == 0 {
		return nil, nil, errors.New("DNS message is not a response")
	}
	if rcode := resp[3] & 0x0F; rcode != 0 {
		name := rcodeNames[rcode]
		if name == "" {
			name = fmt.Sprintf("rcode=%d", rcode)
		}
		return nil, nil, fmt.Errorf("DNS response code %s", name)
	}
	if resp[2]&0x02 != 0 {
		return nil, nil, fmt.Errorf("%w; use -tcp", errDNSResponseTruncated)
	}
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	nscount := int(binary.BigEndian.Uint16(resp[8:10]))
	arcount := int(binary.BigEndian.Uint16(resp[10:12]))
	pos := 12
	if qdcount < 1 {
		return nil, nil, errors.New("DNS response has no question section")
	}
	for range qdcount {
		nameStart := pos
		var err error
		pos, err = skipDNSName(resp, pos)
		if err != nil {
			return nil, nil, err
		}
		if pos+4 > len(resp) {
			return nil, nil, errors.New("truncated question")
		}
		if nameStart == 12 {
			if err := checkResponseQuestion(resp, nameStart, pos, expectName); err != nil {
				return nil, nil, err
			}
		}
		pos += 4
	}
	// Pre-size to a reasonable upper bound: TXT responses in this project
	// carry at most ~28 chunks (a full 8 KB EDNS UDP frame at 254 bytes per
	// character-string). Starting from 0 caused a 0→1→2→4→8→16 grow
	// sequence per response — throws away 3 intermediate slices.
	out := make([]string, 0, 32)
	for range ancount {
		var err error
		pos, err = skipDNSName(resp, pos)
		if err != nil {
			return nil, nil, err
		}
		if pos+10 > len(resp) {
			return nil, nil, errors.New("truncated RR header")
		}
		rtype := binary.BigEndian.Uint16(resp[pos : pos+2])
		pos += 8
		rdlen := int(binary.BigEndian.Uint16(resp[pos : pos+2]))
		pos += 2
		end := pos + rdlen
		if end > len(resp) {
			return nil, nil, errors.New("truncated RDATA")
		}
		if rtype == dnsTypeTXT {
			p := pos
			for p < end {
				sl := int(resp[p])
				p++
				if p+sl > end {
					return nil, nil, errors.New("malformed TXT character-string")
				}
				out = append(out, string(resp[p:p+sl]))
				p += sl
			}
		}
		pos = end
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no TXT response")
	}
	var extra []string
	pos, extra = walkExtraSectionTXT(resp, pos, nscount+arcount)
	return out, extra, nil
}

// walkExtraSectionTXT skips `count` RRs starting at pos and returns the TXT
// character-strings found in them. Structural trouble stops the walk
// without an error: the payload above is already validated, and what a
// resolver appends is not this tunnel's contract to police.
func walkExtraSectionTXT(resp []byte, pos, count int) (int, []string) {
	var extra []string
	for range count {
		next, err := skipDNSName(resp, pos)
		if err != nil {
			return pos, extra
		}
		if next+10 > len(resp) {
			return pos, extra
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		next += 10
		end := next + rdlen
		if end > len(resp) {
			return pos, extra
		}
		if rtype == dnsTypeTXT {
			p := next
			for p < end {
				sl := int(resp[p])
				p++
				if p+sl > end {
					return pos, extra
				}
				extra = append(extra, string(resp[p:p+sl]))
				p += sl
			}
		}
		pos = end
	}
	return pos, extra
}

func skipDNSName(buf []byte, pos int) (int, error) {
	for pos < len(buf) {
		b := buf[pos]
		if b == 0 {
			return pos + 1, nil
		}
		if b&0xC0 == 0xC0 {
			if pos+1 >= len(buf) {
				return 0, errors.New("truncated name pointer")
			}
			return pos + 2, nil
		}
		if b&0xC0 != 0 {
			return 0, errors.New("invalid label length byte")
		}
		next := pos + 1 + int(b)
		if next > len(buf) {
			return 0, errors.New("truncated label")
		}
		pos = next
	}
	return 0, errors.New("unterminated DNS name")
}

// decodeDNSName decodes a (possibly compressed) DNS name at pos with a small
// compression-pointer hop budget so a garbled message cannot spin the decoder.
func decodeDNSName(buf []byte, pos int) (string, error) {
	var sb strings.Builder
	hops := 0
	for {
		if pos >= len(buf) {
			return "", errors.New("truncated DNS name")
		}
		b := buf[pos]
		switch {
		case b == 0:
			return sb.String(), nil
		case b&0xC0 == 0xC0:
			if pos+1 >= len(buf) {
				return "", errors.New("truncated name pointer")
			}
			hops++
			if hops > 4 {
				return "", errors.New("excessive name pointer hops")
			}
			pos = int(binary.BigEndian.Uint16(buf[pos:pos+2]) & 0x3FFF)
		case b&0xC0 != 0:
			return "", errors.New("invalid label length byte")
		default:
			next := pos + 1 + int(b)
			if next > len(buf) {
				return "", errors.New("truncated label")
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(buf[pos+1 : next])
			pos = next
		}
	}
}

// checkResponseQuestion verifies the first question is the one this tunnel
// exchange asked (case/trailing-dot-insensitive), type TXT class IN.
func checkResponseQuestion(resp []byte, nameStart, qtypePos int, expectName string) error {
	got, err := decodeDNSName(resp, nameStart)
	if err != nil {
		return err
	}
	if qtypePos+4 > len(resp) {
		return errors.New("truncated question")
	}
	qtype := binary.BigEndian.Uint16(resp[qtypePos : qtypePos+2])
	qclass := binary.BigEndian.Uint16(resp[qtypePos+2 : qtypePos+4])
	if qtype != dnsTypeTXT || qclass != 1 {
		return fmt.Errorf("DNS question type mismatch: got %d/%d, want %d/1", qtype, qclass, dnsTypeTXT)
	}
	g := strings.TrimSuffix(got, ".")
	e := strings.TrimSuffix(expectName, ".")
	if e == "" {
		return errors.New("expected question name is empty")
	}
	if !strings.EqualFold(g, e) {
		return fmt.Errorf("DNS question mismatch: response for %q, want %q", got, expectName)
	}
	return nil
}

func exchangeUDP(addr string, q []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, ednsUDPBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// udpPoolSockets is the number of independent UDP sockets multiplexing
// queries. Each socket has its own per-id pending map and readLoop, so
// fanning out across them lets bursts of axchg responses parallelise on
// the kernel's recv-queue path. 4 sockets ≈ matches the TCP pool size
// and is enough to keep 96 workers fed without overloading the resolver.
const udpPoolSockets = 4

// udpConnEntry is one persistent UDP socket + its pending-id dispatcher.
type udpConnEntry struct {
	parent   *udpPool
	conn     *net.UDPConn
	mu       sync.Mutex
	pending  map[uint16]chan []byte
	nextID   uint16
	closed   bool
	shutdown bool
}

// udpPool fans out queries across udpPoolSockets independent UDP sockets,
// round-robin. Each socket still multiplexes by DNS transaction ID.
type udpPool struct {
	addr  string
	conns []*udpConnEntry
	next  atomic.Uint64
	wg    sync.WaitGroup
}

func newUDPPool(addr string) (*udpPool, error) {
	p := &udpPool{addr: addr, conns: make([]*udpConnEntry, udpPoolSockets)}
	for i := range p.conns {
		e := &udpConnEntry{parent: p, pending: make(map[uint16]chan []byte), nextID: randomDNSID(), closed: true}
		e.mu.Lock()
		err := e.ensureLocked(5 * time.Second)
		e.mu.Unlock()
		if err != nil {
			p.close()
			return nil, err
		}
		p.conns[i] = e
	}
	return p, nil
}

func dialUDPConn(addr string, timeout time.Duration) (*net.UDPConn, error) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("udp pool: unexpected conn type")
	}
	// Bump kernel UDP recv buffer to 4 MiB per socket. With 96
	// workers fanning across 4 sockets, each socket sees bursts
	// of ~24 in-flight responses; 4 MiB leaves comfortable
	// headroom (≈ 24 × 40 KiB max response × safety). Kernels
	// may silently clamp to net.core.rmem_max.
	_ = uc.SetReadBuffer(4 * 1024 * 1024)
	return uc, nil
}

// ensureLocked makes sure entry has a live UDP socket, redialing after a
// previous read/write error. Caller must hold e.mu.
func (e *udpConnEntry) ensureLocked(timeout time.Duration) error {
	if e.shutdown {
		// Pool shutdown is permanent: the resolver is gone, no retry heals it.
		return &fatalAxchgError{msg: "udp pool closed"}
	}
	if e.conn != nil && !e.closed {
		return nil
	}
	for id, ch := range e.pending {
		close(ch)
		delete(e.pending, id)
	}
	if e.conn != nil {
		_ = e.conn.Close()
		e.conn = nil
	}
	conn, err := dialUDPConn(e.parent.addr, timeout)
	if err != nil {
		e.closed = true
		return err
	}
	e.conn = conn
	e.closed = false
	e.parent.wg.Add(1)
	go e.readLoop(conn)
	return nil
}

func (e *udpConnEntry) readLoop(conn *net.UDPConn) {
	defer e.parent.wg.Done()
	buf := make([]byte, ednsUDPBufferSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			e.mu.Lock()
			owned := e.conn == conn
			if owned {
				e.closed = true
				e.conn = nil
				for id, ch := range e.pending {
					close(ch)
					delete(e.pending, id)
				}
			}
			e.mu.Unlock()
			if owned {
				_ = conn.Close()
			}
			return
		}
		if n < 2 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[:2])
		resp := make([]byte, n)
		copy(resp, buf[:n])
		e.mu.Lock()
		ch, ok := e.pending[id]
		if ok {
			delete(e.pending, id)
		}
		e.mu.Unlock()
		if ok {
			ch <- resp
		}
	}
}

func (p *udpPool) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	if len(q) < 2 {
		return nil, errors.New("query too short")
	}
	idx := int((p.next.Add(1) - 1) % uint64(len(p.conns)))
	return p.conns[idx].exchange(q, timeout)
}

func (e *udpConnEntry) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	return e.exchangeCancel(q, timeout, nil)
}
func (e *udpConnEntry) exchangeCancel(q []byte, timeout time.Duration, cancel <-chan struct{}) ([]byte, error) {
	ch := make(chan []byte, 1)
	e.mu.Lock()
	if err := e.ensureLocked(timeout); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	id, err := dnshelpers.ReserveDNSIDLocked(e.pending, &e.nextID, ch)
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}
	conn := e.conn
	binary.BigEndian.PutUint16(q[:2], id)
	e.mu.Unlock()
	if _, err := conn.Write(q); err != nil {
		e.mu.Lock()
		if e.conn == conn {
			e.closed = true
			e.conn = nil
			for pendingID, pendingCh := range e.pending {
				close(pendingCh)
				delete(e.pending, pendingID)
			}
			_ = conn.Close()
		} else {
			dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		}
		e.mu.Unlock()
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("udp pool closed during exchange")
		}
		return resp, nil
	case <-cancel:
		e.mu.Lock()
		dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		e.mu.Unlock()
		return nil, context.Canceled
	case <-timer.C:
		e.mu.Lock()
		dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		e.mu.Unlock()
		return nil, errors.New("udp exchange timeout")
	}
}

func (e *udpConnEntry) close() {
	e.mu.Lock()
	if e.shutdown {
		e.mu.Unlock()
		return
	}
	e.shutdown = true
	e.closed = true
	conn := e.conn
	e.conn = nil
	for id, ch := range e.pending {
		close(ch)
		delete(e.pending, id)
	}
	e.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (p *udpPool) close() {
	for _, e := range p.conns {
		if e != nil {
			e.close()
		}
	}
	p.wg.Wait()
}

func exchangeTCP(addr string, q []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(q)))
	if err := writeAll(conn, prefix[:]); err != nil {
		return nil, err
	}
	if err := writeAll(conn, q); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(prefix[:]))
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// --- persistent TCP-DNS pool ----------------------------------------------
//
// One-shot exchangeTCP above pays a fresh TCP handshake per query, which
// negates the whole point of using -tcp for the bigger payload budget. The
// pool keeps a fan-out of long-lived TCP-DNS connections; each is written
// under its own mutex, replies are routed back by DNS-ID via a per-conn
// readLoop with its own per-id pipelining (independent readLoop + pending
// map), so adding conns linearly reduces head-of-line contention when
// axchgWorkers keep many round-trips in flight — a slow large reply on one
// socket doesn't stall the others.

// tcpPoolConns is the auto fan-out across persistent TCP DNS connections
// (also the sizing reference point). Each connection multiplexes arbitrary
// concurrent exchanges by transaction ID, but the per-conn read loop still
// serializes frame dispatch and all its in-flight exchanges share ONE lossy
// TCP stream — 16 sockets with 32 axchg workers left visible HoL pressure,
// so the auto default equals the default worker count. -tcp-pool overrides
// it for experiments or constrained resolvers.
const tcpPoolConns = 32

const (
	tcpPoolMinConns = 2
	tcpPoolMaxConns = 128
)

func newTCPPool(addr string) *tcpPool {
	return newTCPPoolSized(addr, 0)
}

// newTCPPoolSized builds a TCP-DNS pool with an explicit fan-out. size <= 0
// means the auto default (tcpPoolConns); values outside [tcpPoolMinConns,
// tcpPoolMaxConns] are clamped so a fat-fingered flag can neither deadlock a
// resolver nor spawn unbounded sockets.
func newTCPPoolSized(addr string, size int) *tcpPool {
	if size <= 0 {
		size = tcpPoolConns
	}
	if size < tcpPoolMinConns {
		size = tcpPoolMinConns
	}
	if size > tcpPoolMaxConns {
		size = tcpPoolMaxConns
	}
	p := &tcpPool{
		addr: addr, closeDone: make(chan struct{}),
		dial: func(a string, t time.Duration) (net.Conn, error) { return net.DialTimeout("tcp", a, t) },
	}
	p.conns = make([]*tcpConnEntry, size)
	for i := range p.conns {
		p.conns[i] = &tcpConnEntry{parent: p, pending: make(map[uint16]chan []byte), nextID: randomDNSID()}
	}
	return p
}

// warm pre-dials every pool socket in the background (best-effort). Dial
// latency is otherwise paid inside the first axchg round of each socket; a
// freshly opened tunnel's first bytes shouldn't eat N sequential dials.
// Goroutines track tcpPool.wg so close() cannot race a half-open dial.
func (p *tcpPool) warm(timeout time.Duration) {
	for _, e := range p.conns {
		e := e
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			e.mu.Lock()
			defer e.mu.Unlock()
			_ = e.ensure(timeout)
		}()
	}
}

type tcpConnEntry struct {
	parent     *tcpPool
	mu         sync.Mutex // owns connection generation, pending IDs and writes
	pending    map[uint16]chan []byte
	nextID     uint16
	conn       net.Conn
	closed     bool
	generation uint64
}

type tcpPool struct {
	addr      string
	conns     []*tcpConnEntry
	next      atomic.Uint64 // round-robin cursor across p.conns
	dial      func(addr string, timeout time.Duration) (net.Conn, error)
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	closeDone chan struct{}
}

// ensure makes sure entry has an open TCP connection, redialing if needed.
// Caller must hold entry.mu. Returns an error if the redial fails — caller
// returns it to the exchange invoker, who may retry on another conn.
func (e *tcpConnEntry) ensure(timeout time.Duration) error {
	e.parent.mu.Lock()
	if e.parent.closed {
		e.parent.mu.Unlock()
		return &fatalAxchgError{msg: "tcp pool closed"}
	}
	if e.conn != nil && !e.closed {
		e.parent.mu.Unlock()
		return nil
	}
	old := e.conn
	e.conn = nil
	e.closed = true
	e.generation++
	if old != nil {
		_ = old.Close()
	}
	for id, ch := range e.pending {
		close(ch)
		delete(e.pending, id)
	}
	e.parent.mu.Unlock()

	conn, err := e.parent.dial(e.parent.addr, timeout)
	if err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	e.parent.mu.Lock()
	if e.parent.closed {
		e.parent.mu.Unlock()
		_ = conn.Close()
		return &fatalAxchgError{msg: "tcp pool closed"}
	}
	e.conn = conn
	e.closed = false
	gen := e.generation
	e.parent.wg.Add(1)
	e.parent.mu.Unlock()
	go e.readLoop(conn, gen)
	return nil
}

// readLoop reads DNS-over-TCP frames (2-byte length prefix + DNS message),
// looks up the DNS ID's pending channel, and hands the payload over.
// Termination: any read error closes the conn and trips all pending senders,
// so they observe the failure instead of waiting forever.
func (e *tcpConnEntry) readLoop(conn net.Conn, generation uint64) {
	defer e.parent.wg.Done()
	defer func() {
		e.mu.Lock()
		if e.conn == conn && e.generation == generation {
			e.closed = true
			_ = conn.Close()
			e.conn = nil
			for id, ch := range e.pending {
				close(ch)
				delete(e.pending, id)
			}
		}
		e.mu.Unlock()
	}()
	var prefix [2]byte
	for {
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return
		}
		rlen := int(binary.BigEndian.Uint16(prefix[:]))
		if rlen < 2 {
			return
		}
		buf := make([]byte, rlen)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		id := binary.BigEndian.Uint16(buf[:2])
		e.mu.Lock()
		ch, ok := e.pending[id]
		if ok {
			delete(e.pending, id)
		}
		e.mu.Unlock()
		if ok {
			ch <- buf
		}
	}
}

// exchange sends q on this conn entry and waits up to timeout for the reply
// keyed by DNS ID. The mu lock only serializes writes onto the TCP socket;
// concurrent readers from readLoop dispatch responses without blocking new
// writes.
func (e *tcpConnEntry) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	return e.exchangeCancel(q, timeout, nil)
}
func (e *tcpConnEntry) exchangeCancel(q []byte, timeout time.Duration, cancel <-chan struct{}) ([]byte, error) {
	if len(q) < 2 {
		return nil, errors.New("query too short")
	}
	ch := make(chan []byte, 1)

	e.mu.Lock()
	if err := e.ensure(timeout); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	id, err := dnshelpers.ReserveDNSIDLocked(e.pending, &e.nextID, ch)
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}
	binary.BigEndian.PutUint16(q[:2], id)

	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(q)))
	conn := e.conn
	gen := e.generation
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	werr := writeAll(conn, prefix[:])
	if werr == nil {
		werr = writeAll(conn, q)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		if e.conn == conn && e.generation == gen {
			e.closed = true
			e.conn = nil
			_ = conn.Close()
			for pendingID, pendingCh := range e.pending {
				close(pendingCh)
				delete(e.pending, pendingID)
			}
		} else {
			dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		}
		e.mu.Unlock()
		return nil, werr
	}
	e.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("tcp pool conn closed during exchange")
		}
		return resp, nil
	case <-cancel:
		e.mu.Lock()
		dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		e.mu.Unlock()
		return nil, context.Canceled
	case <-timer.C:
		e.mu.Lock()
		dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		e.mu.Unlock()
		return nil, errors.New("tcp exchange timeout")
	}
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// exchange picks a conn round-robin. A dead or dying socket falls through to
// one re-pick on the next conn (two conns are usually enough to absorb a
// transient failure without bouncing the call to the caller). A timed-out
// exchange is deliberately NOT retried here: the answer was already waited
// out for one full deadline, a second socket would burn another deadline —
// doubling the cost of every loss — and hide the true per-attempt timing from
// the RTO estimator. Timeout recovery belongs to the caller (retry budget +
// adaptive RTO), which can also rotate the shard suffix.
func (p *tcpPool) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, &fatalAxchgError{msg: "tcp pool closed"}
	}
	if len(p.conns) == 0 {
		return nil, &fatalAxchgError{msg: "tcp pool empty"}
	}
	first := int(p.next.Add(1)-1) % len(p.conns)
	resp, err := p.conns[first].exchange(q, timeout)
	if err == nil {
		return resp, nil
	}
	if len(p.conns) == 1 || isExchangeDeadline(err) || errors.Is(err, context.Canceled) {
		return nil, err
	}
	second := (first + 1) % len(p.conns)
	return p.conns[second].exchange(q, timeout)
}

func (p *tcpPool) close() {
	p.mu.Lock()
	if p.closed {
		done := p.closeDone
		p.mu.Unlock()
		<-done
		return
	}
	p.closed = true
	p.mu.Unlock()
	for _, e := range p.conns {
		e.mu.Lock()
		if e.conn != nil {
			_ = e.conn.Close()
		}
		e.conn = nil
		e.closed = true
		e.generation++
		for id, ch := range e.pending {
			close(ch)
			delete(e.pending, id)
		}
		e.mu.Unlock()
	}
	p.wg.Wait()
	close(p.closeDone)
}
