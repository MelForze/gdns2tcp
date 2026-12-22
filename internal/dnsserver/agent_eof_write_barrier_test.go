package dnsserver

import (
	"bytes"
	"encoding/base32"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

type eofBarrierConn struct {
	net.Conn
	writing chan struct{}
	fin     atomic.Bool
}

func (c *eofBarrierConn) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func (c *eofBarrierConn) CloseWrite() error {
	c.fin.Store(true)
	return nil
}

func TestAgentEOFWaitsForFinalWriteCommitDespiteDuplicateACK(t *testing.T) {
	s := proxyTestServer(t)
	operator, peer := net.Pipe()
	defer peer.Close()
	op := &eofBarrierConn{Conn: operator, writing: make(chan struct{}, 1)}
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	deadline := time.Now().Add(3 * time.Second)
	_ = peer.SetDeadline(deadline)
	payload := bytes.Repeat([]byte("last target bytes"), 32)
	ciphertext := gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, 1, rc.codec.Load().Encode(payload))
	labels := []string{base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ciphertext)}
	written := make(chan string, 1)
	go func() { written <- s.applyAxchgWrite(rc, 1, labels, time.Now()) }()
	select {
	case <-op.writing:
	case <-time.After(time.Second):
		t.Fatal("final write did not reach the operator socket")
	}
	// The sequence is already reserved, so a duplicate can be acknowledged
	// while the original socket write remains blocked on the slow reader.
	if got := s.applyAxchgWrite(rc, 1, labels, time.Now()); got != "ACK 1" {
		t.Fatalf("duplicate write: %s", got)
	}
	args := []string{cid, "1", protocol.SessionMAC(rc.sessionKey, "aeof", 1)}
	if got := s.proxyAgentEOF(args, time.Now()); len(got) != 1 || got[0] != "ERR retry" {
		t.Fatalf("FIN passed the uncommitted final write: %v", got)
	}
	if op.fin.Load() {
		t.Fatal("operator received FIN before its final payload")
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("final payload changed")
	}
	select {
	case status := <-written:
		if status != "ACK 1" {
			t.Fatalf("final write: %s", status)
		}
	case <-time.After(time.Second):
		t.Fatal("final write did not finish after operator read")
	}
	if got := s.proxyAgentEOF(args, time.Now()); len(got) != 1 || got[0] != "OK" {
		t.Fatalf("FIN after final write: %v", got)
	}
	if !op.fin.Load() {
		t.Fatal("operator FIN was not propagated after final payload")
	}
}
