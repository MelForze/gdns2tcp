package dnsserver

import (
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	gproxy "gdns2tcp/internal/proxy"
)

// decodeAreadData reverses the [DATA <seq>, b64…] aread wire for a given seq.
func decodeAreadData(rc *reverseConn, resp []string, seq uint64) ([]byte, error) {
	parsed, err := strconv.ParseUint(strings.TrimPrefix(resp[0], "DATA "), 16, 64)
	if err != nil {
		return nil, err
	}
	if parsed != seq {
		return nil, strconv.ErrRange
	}
	ct, err := base64.StdEncoding.DecodeString(strings.Join(resp[1:], ""))
	if err != nil {
		return nil, err
	}
	pt, err := gproxy.OpenChunk(rc.aead, gproxy.DirServerToClient, seq, ct)
	if err != nil {
		return nil, err
	}
	return rc.codec.Load().Decode(pt)
}

// TestAreadDuplicateNonceReturnsCachedResponse guards audit F-4: a legacy
// agent resending the exact same aread nonce after a lost UDP response must
// receive the byte-identical cached response instead of the pre-fix false
// "Authentication failed." replay rejection that tore tunnels down on
// ordinary 1-5% UDP loss.
func TestAreadDuplicateNonceReturnsCachedResponse(t *testing.T) {
	s := proxyTestServer(t)
	op, opRemote := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = opRemote.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	const payload = "legacy-aread-payload"

	rc.mu.Lock()
	rc.opToAgent.Write([]byte(payload))
	rc.mu.Unlock()

	nonce := uint64(1)
	resp1 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, nonce, false), time.Now().UTC())
	if len(resp1) < 2 || !strings.HasPrefix(resp1[0], "DATA 1") {
		t.Fatalf("first aread=%v, want [DATA 1 …]", resp1)
	}
	decoded1, err := decodeAreadData(rc, resp1, 1)
	if err != nil {
		t.Fatalf("decode first aread chunk: %v", err)
	}
	if string(decoded1) != payload {
		t.Fatalf("first aread payload=%q, want %q", decoded1, payload)
	}

	resp2 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, nonce, false), time.Now().UTC())
	if len(resp2) == 1 && resp2[0] == authFailedResponse {
		t.Fatal("duplicate nonce aread returned a replay auth failure (F-4 regression)")
	}
	if len(resp2) != len(resp1) {
		t.Fatalf("duplicate nonce aread=%v, want byte-identical %v", resp2, resp1)
	}
	for i := range resp1 {
		if resp1[i] != resp2[i] {
			t.Fatalf("duplicate nonce aread segment %d=%q, want %q", i, resp2[i], resp1[i])
		}
	}

	// A fresh nonce keeps the drain going: the buffer was emptied by the
	// first aread, so the tunnel-open answer is WAIT (after one long poll).
	resp3 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, 2, false), time.Now().UTC())
	if len(resp3) != 1 || resp3[0] != "WAIT" {
		t.Fatalf("fresh-nonce aread on empty buffer=%v, want [WAIT]", resp3)
	}
}

// TestAreadEvictedCacheEntryIsIdempotent guards the F-4 eviction path: when
// the cached response is already gone (30 s TTL / 512-entry cap), a
// duplicate nonce re-answers EMPTY while the tunnel lives and CLOSED after
// it ends — never a false replay rejection.
func TestAreadEvictedCacheEntryIsIdempotent(t *testing.T) {
	s := proxyTestServer(t)
	op, opRemote := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = opRemote.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)

	nonce := uint64(7)
	rc.mu.Lock()
	rc.opToAgent.Write([]byte("payload"))
	rc.mu.Unlock()
	resp1 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, nonce, false), time.Now().UTC())
	if !strings.HasPrefix(resp1[0], "DATA 1") {
		t.Fatalf("first aread=%v, want [DATA 1 …]", resp1)
	}

	// Simulate eviction: the janitor drops ready entries past their TTL.
	rc.mu.Lock()
	entry := rc.responseCache[nonce]
	entry.expires = time.Now().UTC().Add(-time.Second)
	rc.mu.Unlock()
	s.proxyCleanupExpired(time.Now().UTC())

	resp2 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, nonce, false), time.Now().UTC())
	if len(resp2) != 1 || resp2[0] != "EMPTY" {
		t.Fatalf("evicted duplicate aread=%v, want [EMPTY] (got auth fail? %v)", resp2, len(resp2) == 1 && resp2[0] == authFailedResponse)
	}

	// After the tunnel ends the same duplicate answers CLOSED.
	s.reverseCloseConn(cid, rc, "test end")
	resp3 := s.proxyAgentRead(sessionAreadArgs(cid, rc.sessionKey, nonce, false), time.Now().UTC())
	if len(resp3) == 1 && resp3[0] == authFailedResponse {
		t.Fatal("evicted duplicate aread after close returned a replay auth failure (F-4 regression)")
	}
	if len(resp3) != 1 || resp3[0] != "CLOSED" {
		t.Fatalf("evicted duplicate aread after close=%v, want [CLOSED]", resp3)
	}
}
