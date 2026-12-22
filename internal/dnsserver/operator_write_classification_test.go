package dnsserver

import (
	"encoding/base32"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	gproxy "gdns2tcp/internal/proxy"
)

// fakeOperatorConn wraps a real net.Conn (net.Pipe) but lets a test pick
// exactly what Write reports, which is how each of the three terminal
// operator-socket causes is produced deterministically without waiting on a
// real 30s write deadline.
type fakeOperatorConn struct {
	net.Conn
	mode string // "ok" | "short" | "eof" | "timeout"
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (c *fakeOperatorConn) Write(p []byte) (int, error) {
	switch c.mode {
	case "short":
		if len(p) == 0 {
			return 0, nil
		}
		return len(p) - 1, nil // one byte short, no error
	case "eof":
		return 0, errors.New("write: broken pipe")
	case "timeout":
		return 0, timeoutErr{}
	default:
		return c.Conn.Write(p)
	}
}

// TestOperatorWriteCauseMarkers pins the three commitOperatorWrite failure
// classes to their machine-scannable markers (wave8): an operator write
// timeout, a closed/piped operator socket, and a short writev must each
// classify DISTINCTLY — before this guard existed all three collapsed into a
// bare "operator write: …" line, which is exactly why curl_rc=28 / curl_rc=52
// ("eternal pause" semantics) could not be triaged from a live log without a
// code dive.
func TestOperatorWriteCauseMarkers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		cause string
	}{
		{"eof", "eof", "opwrite-eof"},
		{"timeout", "timeout", "opwrite-timeout"},
		{"short writev", "short", "opwrite-shortv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := proxyTestServer(t)
			opPipe, peerPipe := net.Pipe()
			defer peerPipe.Close()
			fake := &fakeOperatorConn{Conn: opPipe, mode: tc.mode}
			cid, rc := newReverseTestTunnel(t, s, fake)
			defer s.reverseCloseConn(cid, rc, "test done")

			batch := net.Buffers{[]byte("operator bytes")}
			err := rc.commitOperatorWrite(batch)
			if err == nil {
				t.Fatalf("mode=%s committed cleanly, want failure", tc.mode)
			}
			var ope *operatorWriteError
			if !errors.As(err, &ope) {
				t.Fatalf("mode=%s error %v is not an *operatorWriteError", tc.mode, err)
			}
			if ope.cause != tc.cause {
				t.Fatalf("mode=%s cause=%q, want %q", tc.mode, ope.cause, tc.cause)
			}
			if !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("mode=%s error text %q lost the cause marker %q", tc.mode, err.Error(), tc.cause)
			}
		})
	}
}

// TestOperatorWriteCountsOperatorWriteFails drives the PRODUCTION entry point
// (applyAxchgWrite, the same call chain a live agent's awrite/axchg takes) and
// verifies the new operator_write_fails_total counter advances exactly once
// per terminal failure. This is the observability that replaces counting ERR
// write lines in logs (an operational flood once reported at 2475/week).
func TestOperatorWriteCountsOperatorWriteFails(t *testing.T) {
	s := proxyTestServer(t)
	before := s.metrics.OperatorWriteFails.Load()
	opPipe, peerPipe := net.Pipe()
	defer peerPipe.Close()
	fake := &fakeOperatorConn{Conn: opPipe, mode: "eof"}
	cid, rc := newReverseTestTunnel(t, s, fake)
	defer s.reverseCloseConn(cid, rc, "test done")

	payload := []byte("operator bytes")
	ciphertext := gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, 1, rc.codec.Load().Encode(payload))
	labels := []string{base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ciphertext)}
	if got := s.applyAxchgWrite(rc, 1, labels, time.Now()); got != "ERR write" {
		t.Fatalf("applyAxchgWrite returned %q, want \"ERR write\"", got)
	}
	if after := s.metrics.OperatorWriteFails.Load(); after-before != 1 {
		t.Fatalf("operator_write_fails_total delta=%d, want 1", after-before)
	}
	// Control pair: a stable operator socket plus a healthy write must not
	// advance the counter — otherwise a noisy-but-healthy deploy would hide
	// real ERR write floods in a monotonically climbing gauge.
	s2 := proxyTestServer(t)
	beforeOK := s2.metrics.OperatorWriteFails.Load()
	okPipe, okPeer := net.Pipe()
	defer okPeer.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := okPeer.Read(buf); err != nil {
				return
			}
		}
	}()
	cidOK, rcOK := newReverseTestTunnel(t, s2, okPipe)
	defer s2.reverseCloseConn(cidOK, rcOK, "test done")
	ciphertextOK := gproxy.SealChunk(rcOK.aead, gproxy.DirClientToServer, 1, rcOK.codec.Load().Encode(payload))
	labelsOK := []string{base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ciphertextOK)}
	if got := s2.applyAxchgWrite(rcOK, 1, labelsOK, time.Now()); !strings.HasPrefix(got, "ACK") {
		t.Fatalf("healthy applyAxchgWrite returned %q, want ACK", got)
	}
	if after := s2.metrics.OperatorWriteFails.Load(); after != beforeOK {
		t.Fatalf("operator_write_fails_total moved on success: before=%d after=%d", beforeOK, after)
	}
}
