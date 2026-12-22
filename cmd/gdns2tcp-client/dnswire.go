package main

import (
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
)

const dnsTypeTXT uint16 = 16

var errDNSResponseTruncated = errors.New("DNS response truncated (TC=1)")

// ednsUDPBufferSize is advertised to the server via EDNS0 OPT so it knows it
// can return larger UDP responses (default DNS UDP cap is 512 bytes). 4096 is
// the conventional EDNS0 buffer size and matches what the server can pack
// inside a single UDP datagram when downloads are batched.
const ednsUDPBufferSize uint16 = 4096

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

// buildTXTQuery encodes a DNS query for the TXT record of name, including an
// EDNS0 OPT pseudo-RR in the additional section so the server may respond
// with up to ednsUDPBufferSize bytes over UDP.
func buildTXTQuery(name string, id uint16) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return nil, fmt.Errorf("DNS name too long: %d bytes", len(name))
	}
	buf := make([]byte, 0, 64+len(name))
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x01                             // flags: RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)   // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], 1) // ARCOUNT=1 (OPT record)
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
	binary.BigEndian.PutUint16(trailer[2:4], 1) // CLASS=IN
	buf = append(buf, trailer[:]...)
	// EDNS0 OPT pseudo-RR: root name(1) + type(2) + class=bufsize(2) +
	// extended-RCODE/version/flags(4) + RDLEN=0 (2).
	var opt [11]byte
	binary.BigEndian.PutUint16(opt[1:3], 41) // OPT type
	binary.BigEndian.PutUint16(opt[3:5], ednsUDPBufferSize)
	buf = append(buf, opt[:]...)
	return buf, nil
}

// parseTXTResponse concatenates all TXT character strings from every TXT RR
// in the answer section. Returns an error on truncated/malformed responses
// or non-success rcodes.
// parseTXTResponse validates a DNS response against the query it answers:
// transaction ID, QR bit, and — critically — the question section.  The ID
// alone is only 16 bits: a forwarder/recursive resolver (or middlebox) that
// jumbles parallel answers, or a reflected query, can otherwise satisfy the
// ID check and feed foreign bytes into the transfer.  Such bytes were caught
// only by the final file HMAC, after the whole download had been wasted.
func parseTXTResponse(resp []byte, expectID uint16, expectName string) (string, error) {
	if len(resp) < 12 {
		return "", errors.New("DNS response too short")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectID {
		return "", errors.New("DNS ID mismatch")
	}
	if resp[2]&0x80 == 0 {
		return "", errors.New("DNS message is not a response")
	}
	if rcode := resp[3] & 0x0F; rcode != 0 {
		name := rcodeNames[rcode]
		if name == "" {
			name = fmt.Sprintf("rcode=%d", rcode)
		}
		return "", fmt.Errorf("DNS response code %s", name)
	}
	if resp[2]&0x02 != 0 {
		return "", fmt.Errorf("%w; retrying over TCP is required", errDNSResponseTruncated)
	}
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	pos := 12
	if qdcount < 1 {
		return "", errors.New("DNS response has no question section")
	}
	for i := 0; i < qdcount; i++ {
		nameStart := pos
		var err error
		pos, err = skipDNSName(resp, pos)
		if err != nil {
			return "", err
		}
		if pos+4 > len(resp) {
			return "", errors.New("truncated question section")
		}
		if i == 0 {
			if err := checkQuestion(resp, nameStart, pos, expectName); err != nil {
				return "", err
			}
		}
		pos += 4
	}
	var sb strings.Builder
	for i := 0; i < ancount; i++ {
		var err error
		pos, err = skipDNSName(resp, pos)
		if err != nil {
			return "", err
		}
		if pos+10 > len(resp) {
			return "", errors.New("truncated RR header")
		}
		rtype := binary.BigEndian.Uint16(resp[pos : pos+2])
		pos += 8 // type(2)+class(2)+ttl(4)
		rdlen := int(binary.BigEndian.Uint16(resp[pos : pos+2]))
		pos += 2
		end := pos + rdlen
		if end > len(resp) {
			return "", errors.New("truncated RDATA")
		}
		if rtype == dnsTypeTXT {
			p := pos
			for p < end {
				sl := int(resp[p])
				p++
				if p+sl > end {
					return "", errors.New("malformed TXT character-string")
				}
				sb.Write(resp[p : p+sl])
				p += sl
			}
		}
		pos = end
	}
	if sb.Len() == 0 {
		return "", errors.New("no TXT response")
	}
	return sb.String(), nil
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

// decodeDNSName decodes a (possibly compressed) DNS name at pos. Compression
// pointers are followed with a small hop budget so a garbled or malicious
// message cannot spin the decoder.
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

// checkQuestion verifies that the first question of a response is the question
// we asked (case- and trailing-dot-insensitive per DNS rules) with type TXT
// class IN. This is what makes cross-delivered answers from a jumbling
// forwarder, and reflected queries, unambiguous errors instead of silent
// payload substitutions.
func checkQuestion(resp []byte, nameStart, qtypePos int, expectName string) error {
	got, err := decodeDNSName(resp, nameStart)
	if err != nil {
		return err
	}
	if qtypePos+4 > len(resp) {
		return errors.New("truncated question section")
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

// udpResponseBufs recycles the maximum-size UDP read buffers. exchangeUDP
// used to allocate a fresh 65 535-byte buffer per query — across the
// bench_e2e matrix (~1.2 M queries) that was 77.24 GB of allocation
// traffic, 64.1 % of all client allocations (optimization audit OPT-001).
// The buffer is pure scratch: the only consumer (queryOnce) parses the
// response into a fresh string and then releases the view, so recycling
// is safe as long as callers release exactly once and never retain the
// returned slice.
// The pool stores *[]byte (staticcheck SA6002): a direct []byte value
// allocates a header copy on every Get/Put, defeating the pool on the
// hot download path.
var udpResponseBufs = sync.Pool{
	New: func() any { b := make([]byte, 65535); return &b },
}

// udpPool manages persistent connected UDP sockets for the resolver's DNS
// exchanges. The file client previously dialed a fresh socket per query —
// ~1.2 M socket lifecycles across the bench matrix, syscalls at 44.6 % of
// client CPU, and ephemeral-port exhaustion observed under a pathological
// resolver (optimization audit OPT-003). Sockets are checked out
// exclusively per query: a successful exchange returns the socket to the
// idle list; a timeout or I/O error DISCARDS it, because the timed-out
// query's answer may still arrive late and must never be delivered to the
// next query. A stale duplicate that does slip through is additionally
// rejected by the DNS transaction-ID check in parseTXTResponse.
type udpPool struct {
	addr   string
	mu     sync.Mutex
	idle   []*net.UDPConn
	active map[*net.UDPConn]struct{}
	closed bool
}

func newUDPPool(addr string) *udpPool {
	return &udpPool{addr: addr, active: make(map[*net.UDPConn]struct{})}
}

// acquire checks out an idle socket or dials a fresh connected one.
func (p *udpPool) acquire(timeout time.Duration) (*net.UDPConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errResolverClosed
	}
	if n := len(p.idle); n > 0 {
		conn := p.idle[n-1]
		p.idle = p.idle[:n-1]
		if p.active == nil {
			p.active = make(map[*net.UDPConn]struct{})
		}
		p.active[conn] = struct{}{}
		p.mu.Unlock()
		return conn, nil
	}
	p.mu.Unlock()
	conn, err := net.DialTimeout("udp", p.addr, timeout)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("udp pool: unexpected conn type")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = uc.Close()
		return nil, errResolverClosed
	}
	if p.active == nil {
		p.active = make(map[*net.UDPConn]struct{})
	}
	p.active[uc] = struct{}{}
	p.mu.Unlock()
	return uc, nil
}

// release returns a healthy socket to the idle list, closing it instead if
// the pool was closed while the socket was checked out.
func (p *udpPool) release(conn *net.UDPConn) {
	p.mu.Lock()
	delete(p.active, conn)
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.idle = append(p.idle, conn)
	p.mu.Unlock()
}

// discard closes a socket whose state is no longer trustworthy (timeout or
// I/O error) so it can never serve another query.
func (p *udpPool) discard(conn *net.UDPConn) {
	p.mu.Lock()
	delete(p.active, conn)
	p.mu.Unlock()
	_ = conn.Close()
}

func (p *udpPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	idle := p.idle
	for conn := range p.active {
		idle = append(idle, conn)
	}
	p.active = nil
	p.idle = nil
	p.mu.Unlock()
	for _, conn := range idle {
		_ = conn.Close()
	}
}

// exchange performs one DNS query/response round trip on a pooled socket.
// The returned slice views a pooled scratch buffer: the caller MUST call
// release exactly once after finishing with resp (the parse step copies the
// payload into a string) and MUST NOT retain resp afterwards. On error,
// release is nil and nothing needs freeing.
func (p *udpPool) exchange(q []byte, timeout time.Duration) (resp []byte, release func(), err error) {
	conn, err := p.acquire(timeout)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		p.discard(conn)
		return nil, nil, err
	}
	// Read into the full UDP datagram size. The EDNS0 advertisement above is
	// what compliant servers truncate to, but a server (or middlebox) that
	// ignores it sends larger datagrams without a TC bit; a 4096-byte read
	// buffer silently cut those mid-record ("truncated RDATA" with no TC —
	// audit Finding 6). 65535 is the maximum UDP payload; conn.Read returns
	// the actual datagram length.
	bp := udpResponseBufs.Get().(*[]byte)
	buf := *bp
	n, err := conn.Read(buf)
	if err != nil {
		udpResponseBufs.Put(bp)
		p.discard(conn)
		return nil, nil, err
	}
	return buf[:n], func() {
		udpResponseBufs.Put(bp)
		_ = conn.SetDeadline(time.Time{})
		p.release(conn)
	}, nil
}

// exchangeUDP routes a single query through the persistent UDP socket pool
// (mirroring exchangeTCP's lazy-pool pattern).
func (r *txtResolver) exchangeUDP(addr string, q []byte, timeout time.Duration) ([]byte, func(), error) {
	r.poolMu.Lock()
	if r.closed {
		r.poolMu.Unlock()
		return nil, nil, errResolverClosed
	}
	if r.udpPool == nil {
		r.udpPool = newUDPPool(addr)
	}
	pool := r.udpPool
	r.poolMu.Unlock()
	return pool.exchange(q, timeout)
}

// tcpPoolConns is the number of persistent TCP DNS connections. With
// parallelism=32 default on downloads, a one-connection-per-query
// approach exhausts ephemeral ports after ~16K queries (macOS default
// range) when the file is in the MB range. 16 conns serve as fan-out
// with per-conn DNS-id pipelining (independent readLoop + pending map).
const tcpPoolConns = 16

// tcpPoolBlackHoleThreshold: a conn that times out this many times in a
// row gets force-closed so the next exchange redials. Catches misbehaving
// middleboxes that ACK queries but never deliver responses; without this
// the conn would stay "alive" for the kernel keepalive period (~30s+).
const tcpPoolBlackHoleThreshold = 2

// tcpPoolMaxRetries: pool.exchange tries this many different conns before
// giving up. With 16 conns, three attempts is enough that a single bad
// conn (or two simultaneously bad) doesn't fail an otherwise-healthy
// download burst.
const tcpPoolMaxRetries = 3

type tcpConnEntry struct {
	parent       *tcpPool
	mu           sync.Mutex // covers conn, pending, closed, timeoutCount
	pending      map[uint16]chan []byte
	nextID       uint16
	conn         net.Conn
	closed       bool
	timeoutCount int
}

type tcpPool struct {
	addr      string
	conns     []*tcpConnEntry
	next      atomic.Uint64
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	closeDone chan struct{}
}

func newTCPPool(addr string) *tcpPool {
	p := &tcpPool{addr: addr, closeDone: make(chan struct{})}
	p.conns = make([]*tcpConnEntry, tcpPoolConns)
	for i := range p.conns {
		p.conns[i] = &tcpConnEntry{parent: p, pending: make(map[uint16]chan []byte), nextID: randomDNSID(), closed: true}
	}
	return p
}

// dialTCPConn opens a new TCP DNS conn with the connection tuning that
// matters for long-lived multiplexed use: NoDelay (axchg queries are
// tiny, Nagle hurts), KeepAlive (kernel surfaces dead conns within
// ~30s instead of the OS-default minutes).
func dialTCPConn(addr string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	return conn, nil
}

// ensureLocked makes sure entry has a live TCP conn, redialing after a
// previous read/write error. Caller must hold e.mu. The pending map is
// drained before dial so the new conn starts with a clean slate.
func (e *tcpConnEntry) ensureLocked(timeout time.Duration) error {
	e.parent.mu.Lock()
	if e.parent.closed {
		e.parent.mu.Unlock()
		return errResolverClosed
	}
	if e.conn != nil && !e.closed {
		e.parent.mu.Unlock()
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
	e.parent.mu.Unlock()

	conn, err := dialTCPConn(e.parent.addr, timeout)
	if err != nil {
		e.closed = true
		return err
	}

	e.parent.mu.Lock()
	if e.parent.closed {
		e.parent.mu.Unlock()
		_ = conn.Close()
		return errResolverClosed
	}
	e.conn = conn
	e.closed = false
	e.timeoutCount = 0
	e.parent.wg.Add(1)
	e.parent.mu.Unlock()
	go e.readLoop(conn)
	return nil
}

// readLoop reads framed DNS-over-TCP responses and dispatches by DNS
// transaction ID. The deferred cleanup is gated on `e.conn == conn`:
// without that check, an old readLoop firing AFTER the entry has already
// reconnected would close pending channels owned by the NEW conn — a
// race condition that surfaces as spurious "tcp pool conn closed during
// exchange" errors on healthy queries.
func (e *tcpConnEntry) readLoop(conn net.Conn) {
	defer e.parent.wg.Done()
	defer func() {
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
			e.timeoutCount = 0 // any successful response clears black-hole counter
		}
		e.mu.Unlock()
		if ok {
			ch <- buf
		}
	}
}

var errTCPConnectionClosed = errors.New("tcp pool conn closed during exchange")

func (e *tcpConnEntry) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	return e.exchangeUntil(q, time.Now().Add(timeout))
}

func (e *tcpConnEntry) exchangeUntil(q []byte, deadline time.Time) ([]byte, error) {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var resp []byte
		resp, err = e.exchangeOnce(q, deadline)
		if !errors.Is(err, errTCPConnectionClosed) {
			return resp, err
		}
	}
	return nil, err
}

func (e *tcpConnEntry) exchangeOnce(q []byte, deadline time.Time) ([]byte, error) {
	if len(q) < 2 {
		return nil, errors.New("query too short")
	}
	ch := make(chan []byte, 1)

	e.mu.Lock()
	remaining := time.Until(deadline)
	if remaining <= 0 {
		e.mu.Unlock()
		return nil, errors.New("tcp exchange timeout")
	}
	if err := e.ensureLocked(remaining); err != nil {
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

	// Write prefix+body under e.mu. On any error we hard-close the conn
	// here (not just flag e.closed=true) so the in-flight readLoop
	// returns immediately, and any partial write that desynced the
	// server's framing is followed by a FIN to unblock the server's
	// io.ReadFull.
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(q)))
	_ = conn.SetWriteDeadline(deadline)
	werr := writeAll(conn, prefix[:])
	if werr == nil {
		werr = writeAll(conn, q)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		if e.conn == conn {
			e.closed = true
			e.conn = nil
			for pid, pch := range e.pending {
				close(pch)
				delete(e.pending, pid)
			}
			_ = conn.Close()
		} else {
			dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		}
		e.mu.Unlock()
		return nil, werr
	}
	e.mu.Unlock()

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			// readLoop/close already released this generation's pending map.
			// Another waiter may have reconnected; never tear its connection down.
			return nil, errTCPConnectionClosed
		}
		return resp, nil
	case <-timer.C:
		e.mu.Lock()
		dnshelpers.DeletePendingIfOwnedLocked(e.pending, id, ch)
		e.timeoutCount++
		if e.timeoutCount >= tcpPoolBlackHoleThreshold && e.conn == conn {
			// Black-hole: too many timeouts on this conn. Force-close so
			// the next exchange redials instead of waiting for kernel
			// keepalive (~30s) to surface the dead conn.
			e.closed = true
			e.conn = nil
			for pid, pch := range e.pending {
				close(pch)
				delete(e.pending, pid)
			}
			_ = conn.Close()
			e.timeoutCount = 0
		}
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

// exchange picks a conn round-robin, retrying on different conns up to
// tcpPoolMaxRetries times. With pool=16 and 3 retries, a single dead
// conn (or two simultaneously dead) doesn't fail an otherwise healthy
// download burst.
func (p *tcpPool) exchange(q []byte, timeout time.Duration) ([]byte, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, errResolverClosed
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for attempt := 0; attempt < tcpPoolMaxRetries; attempt++ {
		if time.Until(deadline) <= 0 {
			return nil, errors.New("tcp exchange timeout")
		}
		idx := int((p.next.Add(1) - 1) % uint64(len(p.conns)))
		resp, err := p.conns[idx].exchangeUntil(q, deadline)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p *tcpPool) close() {
	if p == nil {
		return
	}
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
	p.wg.Wait()
	close(p.closeDone)
}
