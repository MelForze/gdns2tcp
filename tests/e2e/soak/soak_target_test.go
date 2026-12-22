package soak

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// soakPattern returns the deterministic byte pattern used by every
// transfer; SHA comparison is against sha256(soakPattern(n)).
func soakPattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*31) ^ byte(i>>9)
	}
	return p
}

func soakSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// shaPrefix shortens a hex SHA for log lines.
func shaPrefix(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// soakSocksConnect runs the binary-level SOCKS5 handshake (RFC 1928;
// username/password auth "gdns2tcp"/<secret> or no-auth) and CONNECTs to
// target over the server's operator-facing listener.
func soakSocksConnect(socksAddr, secret, target string) (net.Conn, error) {
	op, err := net.DialTimeout("tcp", socksAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := op.Write([]byte{0x05, 0x02, 0x02, 0x00}); err != nil {
		op.Close()
		return nil, err
	}
	mr := make([]byte, 2)
	if _, err := io.ReadFull(op, mr); err != nil {
		op.Close()
		return nil, err
	}
	if mr[1] == 0x02 {
		auth := []byte{0x01, byte(len("gdns2tcp"))}
		auth = append(auth, "gdns2tcp"...)
		auth = append(auth, byte(len(secret)))
		auth = append(auth, secret...)
		if _, err := op.Write(auth); err != nil {
			op.Close()
			return nil, err
		}
		status := make([]byte, 2)
		if _, err := io.ReadFull(op, status); err != nil {
			op.Close()
			return nil, err
		}
		if status[1] != 0x00 {
			op.Close()
			return nil, fmt.Errorf("socks auth failed: %v", status)
		}
	} else if mr[1] != 0x00 {
		op.Close()
		return nil, fmt.Errorf("socks: unsupported auth method %#x", mr[1])
	}
	upHost, upPortStr, err := net.SplitHostPort(target)
	if err != nil {
		op.Close()
		return nil, err
	}
	upPort, _ := strconv.Atoi(upPortStr)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(upHost).To4()...)
	req = append(req, byte(upPort>>8), byte(upPort))
	if _, err := op.Write(req); err != nil {
		op.Close()
		return nil, err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(op, rep); err != nil {
		op.Close()
		return nil, err
	}
	if rep[1] != 0x00 {
		op.Close()
		return nil, fmt.Errorf("socks connect failed: %v", rep)
	}
	return op, nil
}

// soakDialRetry dials the SOCKS target with a bounded retry budget: the
// listener may bind slightly after the DNS path answers (startup order),
// and retrying fresh connections is exactly what an operator's client
// does during brief outages. Raw single-shot behaviour (for asserting
// "refused during downtime") stays available via soakSocksConnect.
func soakDialRetry(socksAddr, secret, target string, budget time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(budget)
	var err error
	for {
		var op net.Conn
		op, err = soakSocksConnect(socksAddr, secret, target)
		if err == nil {
			return op, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// ------------------------------------------------------------- target

// soakStartEchoTarget runs a local echo sink: every accepted connection is
// mirrored back. Returns its address.
func soakStartEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// soakSource is the local "GET" target: connections send the requested
// deterministic payload exactly once and close. Three delivery profiles:
//
//	"SLOW"  8 KiB / 125 ms  (64 KiB/s)  — chaos cases: transfers stay
//	                                     mid-flight long enough to inject
//	                                     deterministic chaos;
//	"CALM"  32 KiB / 100 ms (327 KiB/s) — soak traffic: continuous but
//	                                     gentle, so GC sawtooth amplitude
//	                                     stays small enough for RSS-band
//	                                     assertions to be meaningful;
//	"FAST"  unpaced                     — warm-ups and post-recovery.
type soakSource struct {
	addr string
	mu   sync.Mutex
	slow int // completed SLOW transfers
	calm int // completed CALM transfers
	fast int // completed FAST transfers
}

func (s *soakSource) counts() (fast, calm, slow int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fast, s.calm, s.slow
}

func TestSoakSourceCountsConcurrentSnapshot(t *testing.T) {
	src := &soakSource{}
	const updates = 1000
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for range updates {
			src.mu.Lock()
			src.fast++
			src.calm += 2
			src.slow += 3
			src.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range updates {
			fast, calm, slow := src.counts()
			if calm != 2*fast || slow != 3*fast {
				t.Errorf("inconsistent source counts: fast=%d calm=%d slow=%d", fast, calm, slow)
				return
			}
		}
	}()
	close(start)
	wg.Wait()
	if fast, calm, slow := src.counts(); fast != updates || calm != 2*updates || slow != 3*updates {
		t.Fatalf("wrong final source counts: fast=%d calm=%d slow=%d", fast, calm, slow)
	}
}

func soakStartSource(t *testing.T) *soakSource {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	src := &soakSource{addr: ln.Addr().String()}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go src.serve(c)
		}
	}()
	return src
}

func (s *soakSource) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "GET" {
		return
	}
	n, err := strconv.Atoi(fields[2])
	if err != nil || n <= 0 {
		return
	}
	pat := soakPattern(n)
	switch fields[1] {
	case "FAST":
		// A single Write may return short (e.g. socket closed mid-transfer
		// during a chaos/restart window) — silently discarding the count
		// truncated the stream at a random offset, spuriously failing
		// recover-verification loops ("read after N/M bytes: "). Write the
		// full pattern or fail the connection explicitly.
		if err := fullWrite(c, pat); err != nil {
			return
		}
		s.mu.Lock()
		s.fast++
		s.mu.Unlock()
	case "SLOW":
		s.paced(c, pat, 8<<10, 125*time.Millisecond) // 64 KiB/s
		s.mu.Lock()
		s.slow++
		s.mu.Unlock()
	case "CALM":
		s.paced(c, pat, 32<<10, 100*time.Millisecond) // 327 KiB/s
		s.mu.Lock()
		s.calm++
		s.mu.Unlock()
	}
}

// paced writes pat in chunk-sized slices with a fixed pause between them.
func (s *soakSource) paced(c net.Conn, pat []byte, chunk int, pause time.Duration) {
	for off := 0; off < len(pat); off += chunk {
		end := off + chunk
		if end > len(pat) {
			end = len(pat)
		}
		if err := fullWrite(c, pat[off:end]); err != nil {
			return
		}
		time.Sleep(pause)
	}
}

// fullWrite keeps writing b until every byte is on the wire or the conn
// errors. net.Conn.Write may legally return short without an error (or with
// one) on a closing socket; discarding the count silently truncated streams.
func fullWrite(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// soakEchoTransfer pushes n pattern bytes through the tunnel to the echo
// target and requires them back byte-exact.
func soakEchoTransfer(t *testing.T, socksAddr, secret, echoAddr string, n int) error {
	t.Helper()
	op, err := soakDialRetry(socksAddr, secret, echoAddr, soakSocksDialBudget)
	if err != nil {
		return err
	}
	defer op.Close()
	payload := soakPattern(n)
	writeErr := make(chan error, 1)
	go func() {
		_, err := op.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, n)
	_ = op.SetReadDeadline(time.Now().Add(soakTransferReadTO))
	if _, err := io.ReadFull(op, got); err != nil {
		return fmt.Errorf("echo read: %w", err)
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("echo write: %w", err)
	}
	if soakSHA(got) != soakSHA(payload) {
		return fmt.Errorf("echo payload mismatch")
	}
	return nil
}

// gapTracker records the longest wall-clock pause between read advances.
type gapTracker struct {
	last time.Time
	max  time.Duration
}

func (g *gapTracker) tick(now time.Time) {
	if !g.last.IsZero() {
		if d := now.Sub(g.last); d > g.max {
			g.max = d
		}
	}
	g.last = now
}

// soakStreamResult describes one finished (or failed) source download.
type soakStreamResult struct {
	Prefix  string // hex prefix of SHA-256 over the received bytes
	WantSHA string
	Bytes   int
	MaxGap  time.Duration // longest pause between read advances
	Elapsed time.Duration
	Err     error
}

// soakGetStream runs one uninterruptible "GET" (warm-ups, post-recovery
// verification, soak traffic) and returns its result.
func soakGetStream(socksAddr, secret, srcAddr, mode string, n int) soakStreamResult {
	resCh, _ := soakStreamStart(socksAddr, secret, srcAddr, mode, n, 0)
	return <-resCh
}

// soakStreamStart launches one "GET" through the SOCKS tunnel
// asynchronously. It sends the request line and reads exactly n bytes,
// tracking pauses between read advances. When threshold > 0 and that many
// bytes have arrived, fire is closed exactly once — the caller runs its
// chaos injection on its own goroutine while the stream keeps flowing.
// The result arrives on the returned channel when the stream ends (exact
// SHA when healthy, an error when chaos tore it down).
func soakStreamStart(socksAddr, secret, srcAddr, mode string, n, threshold int) (<-chan soakStreamResult, <-chan struct{}) {
	resCh := make(chan soakStreamResult, 1)
	fire := make(chan struct{})
	go func() {
		resCh <- soakStreamDo(socksAddr, secret, srcAddr, mode, n, threshold, fire)
	}()
	return resCh, fire
}

func soakStreamDo(socksAddr, secret, srcAddr, mode string, n, threshold int, fire chan struct{}) (res soakStreamResult) {
	start := time.Now()
	want := soakSHA(soakPattern(n))
	res.WantSHA = want
	defer func() { res.Elapsed = time.Since(start) }()

	op, err := soakDialRetry(socksAddr, secret, srcAddr, soakSocksDialBudget)
	if err != nil {
		res.Err = fmt.Errorf("socks dial: %w", err)
		return res
	}
	defer op.Close()
	if _, err := io.WriteString(op, fmt.Sprintf("GET %s %d\n", mode, n)); err != nil {
		res.Err = fmt.Errorf("source request: %w", err)
		return res
	}
	hasher := sha256.New()
	hexOf := func() string { return hex.EncodeToString(hasher.Sum(nil)) }
	var gap gapTracker
	var once sync.Once
	buf := make([]byte, 32<<10)
	for res.Bytes < n {
		_ = op.SetReadDeadline(time.Now().Add(soakTransferReadTO))
		nr, err := op.Read(buf)
		if nr > 0 {
			gap.tick(time.Now())
			hasher.Write(buf[:nr])
			res.Bytes += nr
			if threshold > 0 && res.Bytes >= threshold {
				once.Do(func() { close(fire) })
			}
		}
		if err != nil {
			if res.Bytes >= n {
				break
			}
			res.Err = fmt.Errorf("read after %d/%d bytes: %w", res.Bytes, n, err)
			res.Prefix = shaPrefix(hexOf())
			res.MaxGap = gap.max
			return res
		}
	}
	res.Prefix = shaPrefix(hexOf())
	res.MaxGap = gap.max
	if got := hexOf(); got != want {
		res.Err = fmt.Errorf("SHA mismatch: got %s want %s", shaPrefix(got), want)
	}
	return res
}

// awaitStreamUntil blocks for one stream result until the case deadline.
// A stream that outlives its budget is a hang: a hard failure, never a
// silent wait.
func awaitStreamUntil(t *testing.T, resCh <-chan soakStreamResult, dl time.Time, label string) soakStreamResult {
	t.Helper()
	select {
	case res := <-resCh:
		return res
	case <-time.After(time.Until(dl)):
		t.Fatalf("%s: stream hung past the case deadline (%v)", label, time.Until(dl))
		return soakStreamResult{}
	}
}

// awaitFireUntil blocks until the transfer has pushed chaosTriggerBytes
// through the tunnel — the deterministic mid-transfer chaos point.
func awaitFireUntil(t *testing.T, resCh <-chan soakStreamResult, fire <-chan struct{}, dl time.Time, label string) {
	t.Helper()
	select {
	case <-fire:
		return
	case res := <-resCh:
		t.Fatalf("%s: stream ended before reaching the chaos trigger threshold: %+v", label, res)
	case <-time.After(time.Until(dl)):
		t.Fatalf("%s: stream never reached %d bytes before the case deadline", label, chaosTriggerBytes)
	}
}
