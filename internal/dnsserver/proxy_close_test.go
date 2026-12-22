package dnsserver

import (
	"bufio"
	"encoding/base32"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// newReverseTestTunnel builds a tunnel with a live operator socket on the
// given reverseConn via reverseEnqueueOpen and removes it from the pending
// queue so an agent poll cannot pick it up.
func newReverseTestTunnel(t *testing.T, s *Server, op net.Conn) (cid string, rc *reverseConn) {
	t.Helper()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatal(err)
	}
	s.reverse.mu.Lock()
	for i, pending := range s.reverse.pending {
		if pending == rc {
			last := len(s.reverse.pending) - 1
			s.reverse.pending[i] = s.reverse.pending[last]
			s.reverse.pending[last] = nil
			s.reverse.pending = s.reverse.pending[:last]
			break
		}
	}
	s.reverse.mu.Unlock()
	return cid, rc
}

// axchgReadArgs builds a pure-read (writeSeq=0) axchg query with an optional
// a-<ack> label, matching the wire the real agent sends.
func axchgReadArgs(key [32]byte, cid string, nonce uint64, readAck uint64) []string {
	args := []string{cid, "0"}
	if readAck > 0 {
		args = append(args, "a-"+strconv.FormatUint(readAck, 16))
	}
	args = append(args, strconv.FormatUint(nonce, 16), protocol.SessionMAC(key, "axchg", nonce))
	return args
}

// TestCollectAxchgReadRedeliversLostChunkBeforeCLOSED guards the audited data
// loss: an outbound chunk the agent never received (lost aread/axchg response)
// must be re-delivered on the next axchg instead of stranding a gap behind a
// CLOSED. Without re-delivery the agent truncates its stream at the gap
// ("stream truncated at seq N, K chunks lost" → silent target data loss).
func TestCollectAxchgReadRedeliversLostChunkBeforeCLOSED(t *testing.T) {
	s := proxyTestServer(t)
	op, opRemote := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = opRemote.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	const payload = "request-bytes"

	rc.mu.Lock()
	rc.opToAgent.Write([]byte(payload))
	rc.mu.Unlock()

	// 1. First axchg drains the chunk: seq 1 is retained in outbound until
	// the agent acks it. Simulates a delivered response.
	base := time.Now().UTC()
	nonce1 := uint64(1)
	resp1 := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, nonce1, 0), base, nil)
	if len(resp1) < 2 || resp1[0] != "ACK 0" || !strings.HasPrefix(resp1[1], "DATA 1") {
		t.Fatalf("first axchg=%v, want [ACK 0 DATA 1 …]", resp1)
	}
	decoded1, err := decodeAxchgData(rc, resp1, 1)
	if err != nil {
		t.Fatalf("decode chunk 1: %v", err)
	}
	if string(decoded1) != payload {
		t.Fatalf("chunk 1 payload=%q, want %q", decoded1, payload)
	}

	// 2. The agent's ACK for seq 1 is still in flight (it rides a later
	// request) and the operator half-closed. While the retransmit timer has
	// not yet elapsed the chunk is merely retained — the poll answers EMPTY,
	// never CLOSED and never a duplicate copy (O3: an ACK-in-flight chunk
	// must not be re-pulled).
	rc.mu.Lock()
	rc.opClosed = true
	rc.mu.Unlock()
	nonce2 := uint64(2)
	resp2 := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, nonce2, 0), base.Add(time.Millisecond), nil)
	if len(resp2) < 2 || resp2[0] != "ACK 0" {
		t.Fatalf("in-window axchg head=%v, want ACK 0", resp2)
	}
	if strings.HasPrefix(resp2[1], "DATA ") || resp2[1] == "CLOSED" {
		t.Fatalf("in-window axchg read=%v, want EMPTY (retained chunk, ACK in flight)", resp2[1])
	}

	// The response really was lost: past the retransmit window the retained
	// chunk must be re-delivered — never CLOSED on top of a stranded gap
	// ("stream truncated at seq N, K chunks lost" → silent target data loss).
	resp3 := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, 3, 0), base.Add(time.Second), nil)
	if len(resp3) < 2 || resp3[0] != "ACK 0" || !strings.HasPrefix(resp3[1], "DATA 1") {
		t.Fatalf("lost-chunk axchg=%v, want re-delivered [ACK 0 DATA 1 …] (stranded gap → stream truncation)", resp3)
	}
	decoded2, err := decodeAxchgData(rc, resp3, 1)
	if err != nil {
		t.Fatalf("decode re-delivered chunk: %v", err)
	}
	if string(decoded2) != payload {
		t.Fatalf("re-delivered payload=%q, want %q", decoded2, payload)
	}

	// 3. The agent acks the highest contiguous written seq; the retained
	// chunk is released, and only then may the poll surface CLOSED.
	resp4 := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, 4, 1), base.Add(2*time.Second), nil)
	if len(resp4) < 1 || resp4[0] != "ACK 0" {
		t.Fatalf("acked axchg head=%v, want ACK 0", resp4)
	}
	if len(resp4) < 2 || resp4[1] != "CLOSED" {
		t.Fatalf("post-ack axchg read=%v, want CLOSED (outbound released)", resp4[1])
	}
}

// decodeAxchgData reverses the [ACK|CLOSED, DATA <seq>, b64…] wire for a
// given expected seq.
func decodeAxchgData(rc *reverseConn, resp []string, seq uint64) ([]byte, error) {
	parsed, err := strconv.ParseUint(strings.TrimPrefix(resp[1], "DATA "), 16, 64)
	if err != nil {
		return nil, err
	}
	if parsed != seq {
		return nil, strconv.ErrRange
	}
	ct, err := base64.StdEncoding.DecodeString(strings.Join(resp[2:], ""))
	if err != nil {
		return nil, err
	}
	pt, err := gproxy.OpenChunk(rc.aead, gproxy.DirServerToClient, seq, ct)
	if err != nil {
		return nil, err
	}
	return rc.codec.Load().Decode(pt)
}

// TestReversePumpHalfCloseKeepsReplyAlive guards the audited half-close data
// loss: after the operator closes its write side (EOF), the pump must keep
// the SOCKS socket open until the tunnel ends so the target's remaining
// response still reaches the operator. Returning on EOF fired
// handleSOCKS5Operator's deferred conn.Close() immediately and every reply
// sent after the half-close was lost ("operator write: writev … use of
// closed network connection" → the client received zero bytes).
func TestReversePumpHalfCloseKeepsReplyAlive(t *testing.T) {
	oldWait := reverseHalfCloseWait
	reverseHalfCloseWait = 2 * time.Second
	t.Cleanup(func() { reverseHalfCloseWait = oldWait })

	s := proxyTestServer(t)
	srv, cli := socksTCPPair(t)
	cid, rc := newReverseTestTunnel(t, s, srv)
	const request = "half-close-request"
	const reply = "half-close-reply\n"

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		s.reversePumpOperator(cid, rc)
	}()

	// Operator sends its request.
	if _, err := cli.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	// Agent drains it via axchg (pure read): the chunk is retained until
	// the agent acks it through the a- label.
	nonce1 := uint64(1)
	resp := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, nonce1, 0), time.Now().UTC(), nil)
	if len(resp) < 2 || !strings.HasPrefix(resp[1], "DATA 1") {
		t.Fatalf("drain axchg=%v, want DATA 1", resp)
	}

	// Operator half-closes its write side: the pump observes EOF, marks
	// opClosed, and parks instead of returning.
	if err := cli.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	// The target's reply flows back through awrite AFTER the half-close.
	rc.mu.Lock()
	enc := sealAgentChunk(rc, 1, []byte(reply))
	rc.mu.Unlock()
	smac := protocol.SessionMAC(rc.sessionKey, "awrite", 1)
	writeResp := s.proxyAgentWrite([]string{cid, "1", enc, smac}, time.Now().UTC())
	if len(writeResp) != 1 || writeResp[0] != "OK" {
		t.Fatalf("awrite after half-close=%v, want OK (socket closed → reply lost)", writeResp)
	}
	line, err := bufio.NewReader(cli).ReadString('\n')
	if err != nil || line != reply {
		t.Fatalf("operator read=%q (%v), want %q — reply lost after half-close", line, err, reply)
	}

	// The agent ends the tunnel: the park must wake and the pump must
	// terminate without waiting for the full reverseHalfCloseWait.
	s.reverseCloseConn(cid, rc, "test agent close")
	select {
	case <-pumpDone:
	case <-time.After(5 * time.Second):
		t.Fatal("pump did not terminate after tunnel end (half-close park leaked)")
	}
}

// sealAgentChunk seals target→operator bytes the way the real agent does.
func sealAgentChunk(rc *reverseConn, seq uint64, data []byte) string {
	ct := gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, seq, rc.codec.Load().Encode(data))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ct))
}

// socksTCPPair returns a loopback TCP pair (net.Pipe cannot express
// half-close: CloseWrite is required for the EOF path).
func socksTCPPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type pairResult struct {
		srv net.Conn
		err error
	}
	res := make(chan pairResult, 1)
	go func() {
		srv, err := ln.Accept()
		res <- pairResult{srv, err}
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p := <-res
	if p.err != nil {
		t.Fatal(p.err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = cli.Close()
		_ = p.srv.Close()
	})
	return p.srv, cli
}
