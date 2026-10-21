package dnsserver

import (
	"crypto/cipher"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAxchgDoesNotCloseWhileDataIsBeingEncoded(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	// State immediately after a collector drained the last bytes and
	// released rc.mu to encode them; another collector must not send EOF.
	rc.mu.Lock()
	rc.opClosed = true
	rc.outboundInFlight = 1
	rc.outboundReservedBytes = 7
	rc.mu.Unlock()
	for _, retained := range []bool{false, true} {
		var out []string
		if retained {
			out = s.collectRetainedAxchgRead(rc, time.Now())
		} else {
			out = s.collectAxchgRead(rc, 100, time.Now(), false)
		}
		if len(out) != 1 || out[0] != "EMPTY" {
			t.Fatalf("retained=%v response=%v during encode, want EMPTY", retained, out)
		}
	}
	rc.mu.Lock()
	rc.outboundInFlight = 0
	rc.outboundReservedBytes = 0
	rc.mu.Unlock()
	if out := s.collectAxchgRead(rc, 100, time.Now(), false); out[0] != "CLOSED" {
		t.Fatalf("drained response=%v", out)
	}
}

func TestOperatorWriteReservedBeforeTransferMutexIsReleased(t *testing.T) {
	rc := &reverseConn{oooWrite: map[uint64][]byte{1: []byte("reply")}}
	rc.mu.Lock()
	batch := rc.drainContiguousWritesLocked(32)
	rc.mu.Unlock()
	if len(batch) != 1 {
		t.Fatal("reply not drained")
	}
	started := time.Unix(100, 0)
	if wait := rc.halfCloseRemaining(started, started.Add(time.Minute), 30*time.Second); wait != 30*time.Second {
		t.Fatalf("drained write unprotected before commit: pending=%d wait=%v", rc.operatorWritesInFlight.Load(), wait)
	}
}

type pausedSeal struct {
	cipher.AEAD
	entered, release chan struct{}
}

func (p *pausedSeal) Seal(dst, nonce, plain, additional []byte) []byte {
	close(p.entered)
	<-p.release
	return p.AEAD.Seal(dst, nonce, plain, additional)
}

func TestLegacyReadDoesNotCloseDuringEncoding(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	paused := &pausedSeal{AEAD: rc.aead, entered: make(chan struct{}), release: make(chan struct{})}
	rc.aead = paused
	rc.mu.Lock()
	rc.opClosed = true
	rc.opToAgent.WriteString("last bytes")
	rc.mu.Unlock()
	done := make(chan []string, 1)
	go func() { done <- s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, 1, false), time.Now()) }()
	<-paused.entered
	out := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, 2, false), time.Now())
	close(paused.release)
	first := <-done
	if out[0] == "CLOSED" {
		t.Fatal("legacy read sent CLOSED before last DATA was encoded")
	}
	if !strings.HasPrefix(first[0], "DATA ") {
		t.Fatalf("first read=%v", first)
	}
	if out := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, 3, false), time.Now()); out[0] != "CLOSED" {
		t.Fatalf("completed legacy read=%v", out)
	}
}

func TestLegacyDuplicateDoesNotCloseWithBufferedData(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	rc.mu.Lock()
	rc.acceptNonce(1)
	rc.opClosed = true
	rc.opToAgent.WriteString("more bytes")
	rc.mu.Unlock()
	if out := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, 1, false), time.Now()); out[0] == "CLOSED" {
		t.Fatal("duplicate closed before buffered legacy DATA was read")
	}
}

func TestResponseFIFOIsBoundedBelowCapacity(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	now := time.Now()
	rc.mu.Lock()
	rc.expires = now.Add(24 * time.Hour)
	rc.mu.Unlock()
	for i := uint64(1); i <= 2000; i++ {
		now = now.Add(5 * time.Second)
		rc.mu.Lock()
		rc.beginResponse(i, now)
		rc.mu.Unlock()
		rc.finishResponse(i, []string{"ACK 0", "EMPTY"}, now)
		s.proxyCleanupExpired(now)
	}
	rc.mu.Lock()
	queued := len(rc.responseOrder) - rc.responseOrderHead
	live := len(rc.responseCache)
	rc.mu.Unlock()
	if queued > 2*maxProxyResponseCache {
		t.Fatalf("low-traffic FIFO leaked: queued=%d live=%d", queued, live)
	}
	s.proxyCleanupExpired(now.Add(proxyResponseTTL + time.Second))
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.responseOrder) != 0 || cap(rc.responseOrder) != 0 || rc.responseOrderHead != 0 {
		t.Fatalf("empty cache retains FIFO storage: len=%d cap=%d head=%d", len(rc.responseOrder), cap(rc.responseOrder), rc.responseOrderHead)
	}
}

func TestHalfCloseWaitDoesNotExpirePendingDelivery(t *testing.T) {
	old := reverseHalfCloseWait
	reverseHalfCloseWait = 20 * time.Millisecond
	defer func() { reverseHalfCloseWait = old }()
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	defer peer.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	rc.mu.Lock()
	rc.opClosed = true
	rc.outboundInFlight = 1
	rc.mu.Unlock()
	done := make(chan struct{})
	go func() { s.reverseAwaitAgentClose(cid, rc); close(done) }()
	select {
	case <-done:
		t.Fatal("half-close timer discarded pending delivery")
	case <-time.After(60 * time.Millisecond):
	}
	s.reverseCloseConn(cid, rc, "agent finished")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("agent close did not wake handler")
	}
}

func TestHalfCloseServerActivityBeyondThirtySeconds(t *testing.T) {
	var rc reverseConn
	started := time.Unix(100, 0)
	rc.lastPayloadTime.Store(started.Add(39 * time.Second).UnixNano())
	if wait := rc.halfCloseRemaining(started, started.Add(40*time.Second), 30*time.Second); wait != 29*time.Second {
		t.Fatalf("active response wait=%v want 29s", wait)
	}
	rc.operatorWritesInFlight.Add(1)
	if wait := rc.halfCloseRemaining(started, started.Add(2*time.Minute), 30*time.Second); wait != 30*time.Second {
		t.Fatalf("pending delivery wait=%v want 30s", wait)
	}
	rc.operatorWritesInFlight.Add(-1)
	if wait := rc.halfCloseRemaining(started, started.Add(2*time.Minute), 30*time.Second); wait > 0 {
		t.Fatalf("idle connection retained for %v", wait)
	}
	rc.agentClosed = true
	if wait := rc.halfCloseRemaining(started, started, 30*time.Second); wait > 0 {
		t.Fatal("closed connection still waiting")
	}
}
