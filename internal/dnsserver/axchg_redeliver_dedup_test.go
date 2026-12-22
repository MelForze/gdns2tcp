package dnsserver

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// This file pins the O3 downlink re-pull deduplication behaviour (found in
// the live O1 upload-heavy A/B on 2026-12-01: axchg_bytes_down_total carried
// 1.2-2.4x the useful bytes even at 0% loss, growing with the packed chunk
// size — a re-pull of already-delivered chunks, not network loss).
//
// The mechanism under test: collectAxchgRead answers a fresh-nonce poll that
// finds no new operator data by RE-SENDING the oldest retained (read-ACK
// pending) outgoing chunk. The read ACK is latent by design — it piggybacks
// on the NEXT request and only advances after the agent wrote the bytes to
// its target — so on a healthy channel every chunk sits un-acked for at
// least one round-trip while the worker pipeline keeps polling, and each of
// those polls pulled a byte-identical copy of the chunk again. The agent's
// reorder buffer drops the duplicates (target stream stayed SHA-exact), but
// every copy inflated axchg_bytes_down_total and burned a whole DNS round
// that could have carried fresh payload.
//
// Timeline note: the tests drive a logical clock through the `now` parameter
// of collectAxchgRead/proxyAgentExchange — no wall sleeps, fully
// deterministic.

// logicalPoll runs one pure-read phase against the conn at a caller-chosen
// instant. It mirrors exactly what proxyAgentExchangeFull's read phase does
// but without the long-poll park (the park is only a latency optimisation).
func logicalPoll(t *testing.T, s *Server, rc *reverseConn, now time.Time) []string {
	t.Helper()
	return s.collectAxchgRead(rc, 1024, now, false)
}

// TestAxchgHealthyChannelNoDuplicateSeqRePull is the O3 trap (scenario a):
// while a delivered chunk's read ACK is still in flight — the normal state
// on a healthy channel, where the ACK can only arrive with a later request —
// follow-up polls must not re-pull it. A duplicate here is a "repeated
// pull": the agent counts the payload again and spends a DNS round on data
// it already has. Expected: 0 duplicate deliveries of the same seq across
// the ACK-flight window.
func TestAxchgHealthyChannelNoDuplicateSeqRePull(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const payload = "operator-to-target-upload-chunk"
	rc.mu.Lock()
	rc.opToAgent.WriteString(payload)
	rc.mu.Unlock()

	// One packed chunk: the drain empties the buffer, seq 1 is retained
	// until the agent's read ACK — which has not even been sent yet.
	base := time.Now().UTC()
	first := logicalPoll(t, s, rc, base)
	if len(first) < 2 || first[0] != "DATA 1" {
		t.Fatalf("first pull=%v, want [DATA 1 …]", first)
	}
	decoded, err := decodeAreadData(rc, first, 1)
	if err != nil {
		t.Fatalf("decode first chunk: %v", err)
	}
	if string(decoded) != payload {
		t.Fatalf("first chunk payload=%q, want %q", decoded, payload)
	}

	// A healthy channel delivers the ACK within about one round-trip; the
	// agent's pipeline keeps issuing polls in the meantime. All of these
	// polls happen inside the ACK's flight window (same logical instant).
	dups := 0
	for i := 0; i < 7; i++ {
		resp := logicalPoll(t, s, rc, base)
		if len(resp) > 0 && strings.HasPrefix(resp[0], "DATA ") {
			dups++
			t.Logf("duplicate re-pull #%d: %s", dups, resp[0])
		}
	}
	if dups != 0 {
		t.Fatalf("healthy channel re-pulled the ACK-in-flight chunk %d times after its original delivery; want ~0 (O3)", dups)
	}
}

// TestAxchgUnackedWindowBackpressuresInsteadOfRePulling is the second O3
// trap location: the maxOutboundUnacked gate. When the un-acked window is
// full the server must hold new data back (EMPTY) — NOT re-send an old
// chunk the agent already has. Re-sending here is another form of the same
// duplicate re-pull: it burns the round while fresh operator bytes wait.
func TestAxchgUnackedWindowBackpressuresInsteadOfRePulling(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	base := time.Now().UTC()
	// Fill the un-acked window through the real drain path so each retained
	// chunk carries a realistic "just sent" timestamp.
	for i := 0; i < maxOutboundUnacked; i++ {
		rc.mu.Lock()
		rc.opToAgent.WriteByte('x')
		rc.mu.Unlock()
		resp := logicalPoll(t, s, rc, base)
		if len(resp) < 1 || !strings.HasPrefix(resp[0], "DATA ") {
			t.Fatalf("filler pull %d=%v, want DATA", i, resp)
		}
	}

	// Window full, one more fresh byte waiting: the poll must report EMPTY
	// (backpressure) rather than re-pull retained chunk 1, and must not
	// drain the fresh byte either (the window cannot retain it).
	rc.mu.Lock()
	rc.opToAgent.WriteByte('y')
	seqBefore := rc.seqOpToA
	rc.mu.Unlock()

	resp := logicalPoll(t, s, rc, base)
	if len(resp) > 0 && strings.HasPrefix(resp[0], "DATA ") {
		t.Fatalf("full un-acked window re-pulled %s instead of holding backpressure (O3 duplicate re-pull)", resp[0])
	}
	if len(resp) != 1 || resp[0] != "EMPTY" {
		t.Fatalf("full un-acked window poll=%v, want [EMPTY]", resp)
	}
	rc.mu.Lock()
	seqAfter := rc.seqOpToA
	rc.mu.Unlock()
	if seqBefore != seqAfter {
		t.Fatalf("full un-acked window drained a fresh chunk: seq %d → %d", seqBefore, seqAfter)
	}
}

// TestAxchgRetransmitWindowGatesRetainedReSend (scenario a + в) pins the
// suppression/load-shedding boundary: while the ACK for a retained chunk is
// merely in flight the chunk must NOT be re-sent; once the retransmit
// window has elapsed without an ACK the chunk IS re-sent (the lost-answer
// recovery path), byte-identical. After the ACK the chunk is released and
// never re-sent again.
func TestAxchgRetransmitWindowGatesRetainedReSend(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const payload = "lost-response-recovery-bytes"
	rc.mu.Lock()
	rc.opToAgent.WriteString(payload)
	rc.mu.Unlock()

	base := time.Now().UTC()
	if resp := logicalPoll(t, s, rc, base); len(resp) < 2 || resp[0] != "DATA 1" {
		t.Fatalf("first pull=%v, want [DATA 1 …]", resp)
	}

	// Still inside the retransmit window: the ACK may simply be late.
	resp := logicalPoll(t, s, rc, base.Add(time.Millisecond))
	if len(resp) > 0 && strings.HasPrefix(resp[0], "DATA ") {
		t.Fatalf("re-sent %s inside the retransmit window (duplicate re-pull, O3)", resp[0])
	}
	if len(resp) != 1 || resp[0] != "EMPTY" {
		t.Fatalf("in-window poll=%v, want [EMPTY]", resp)
	}

	// Past the window with no ACK: the original answer was lost. Re-send.
	resp = logicalPoll(t, s, rc, base.Add(time.Second))
	if len(resp) < 2 || resp[0] != "DATA 1" {
		t.Fatalf("past-window poll=%v, want re-delivered [DATA 1 …] (lost-answer recovery, scenario v)", resp)
	}
	decoded, err := decodeAreadData(rc, resp, 1)
	if err != nil {
		t.Fatalf("decode re-sent chunk: %v", err)
	}
	if string(decoded) != payload {
		t.Fatalf("re-sent payload=%q, want %q (retransmit must be byte-identical)", decoded, payload)
	}

	// The ACK lands: the chunk is released and even a late poll must stay
	// EMPTY — no more re-sends of an acknowledged seq.
	rc.mu.Lock()
	rc.applyReadAck(1, base.Add(2*time.Second))
	rc.mu.Unlock()
	resp = logicalPoll(t, s, rc, base.Add(2*time.Second))
	if len(resp) != 1 || resp[0] != "EMPTY" {
		t.Fatalf("post-ACK poll=%v, want [EMPTY] (acked seq must never be re-delivered)", resp)
	}
}

// TestAxchgSameNonceRetryDeliversLostChunkExactlyOnce (scenario в) guards
// the primary loss-recovery channel: a retry of the EXACT SAME request nonce
// (the client keeps nonce and write seq across transport retries) gets a
// byte-identical answer from the response cache, and the agent's seq-level
// dedup applies the chunk exactly once. Retransmits and duplicate requests
// must stay safe — that invariant must survive the O3 dedup work unchanged.
func TestAxchgSameNonceRetryDeliversLostChunkExactlyOnce(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const payload = "request-bytes-payload"
	rc.mu.Lock()
	rc.opToAgent.WriteString(payload)
	rc.mu.Unlock()

	now := time.Now().UTC()
	nonce := uint64(42)
	args := axchgReadArgs(rc.sessionKey, cid, nonce, 0)
	first := s.proxyAgentExchange(args, now, nil)
	if len(first) < 3 || first[0] != "ACK 0" || !strings.HasPrefix(first[1], "DATA 1") {
		t.Fatalf("first axchg=%v, want [ACK 0 DATA 1 …]", first)
	}
	firstChunk, err := decodeAxchgData(rc, first, 1)
	if err != nil {
		t.Fatalf("decode first chunk: %v", err)
	}

	// The DNS answer was lost; the client retries the identical request.
	// The response must be byte-identical.
	retry := s.proxyAgentExchange(args, now.Add(200*time.Millisecond), nil)
	if len(retry) != len(first) {
		t.Fatalf("same-nonce retry=%v, want byte-identical %v", retry, first)
	}
	for i := range first {
		if retry[i] != first[i] {
			t.Fatalf("same-nonce retry segment %d=%q, want %q", i, retry[i], first[i])
		}
	}

	// Even an evicted cache entry re-answers from the retained outbound
	// copy (the delayed-TCP-retry case) — still exactly the same seq.
	rc.mu.Lock()
	delete(rc.responseCache, nonce)
	rc.mu.Unlock()
	late := s.proxyAgentExchange(args, now.Add(400*time.Millisecond), nil)
	if len(late) != len(first) {
		t.Fatalf("evicted-cache retry=%v, want byte-identical %v", late, first)
	}
	for i := range first {
		if late[i] != first[i] {
			t.Fatalf("evicted-cache retry segment %d=%q, want %q", i, late[i], first[i])
		}
	}

	// The agent applies all three copies through its reorder buffer: the
	// target must see the payload exactly once.
	applied := applyInOrder(t, []arrival{
		{1, firstChunk},
		{1, mustChunk(t, rc, retry, 1)},
		{1, mustChunk(t, rc, late, 1)},
	})
	if !bytes.Equal(applied, []byte(payload)) {
		t.Fatalf("target stream after duplicates=%q, want %q", applied, payload)
	}
}

// TestAxchgPauseAndRepeatsAfterItStayByteExact (scenario г) models the E4
// partial-reset shape: chunks delivered but ACKs stuck behind a transport
// outage, then a long pause, then the pipeline resumes and REPEATS land
// (retried nonces and fresh polls re-sending the ancient retained chunks).
// The repeats are legitimate recovery — the hard invariant is that the
// target stream stays byte-exact with every seq applied exactly once.
func TestAxchgPauseAndRepeatsAfterItStayByteExact(t *testing.T) {
	s := proxyTestServer(t)
	op, peer := net.Pipe()
	t.Cleanup(func() { _ = op.Close(); _ = peer.Close() })
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")

	const part1 = "first-half-of-the-payload;"
	const part2 = "second-half-of-the-payload"
	rc.mu.Lock()
	rc.opToAgent.WriteString(part1)
	rc.mu.Unlock()

	base := time.Now().UTC()
	// Two packed pulls into the agent; the ACKs never leave the agent
	// before the outage — readAck stays at 0.
	resp1 := logicalPoll(t, s, rc, base)
	if len(resp1) < 2 || resp1[0] != "DATA 1" {
		t.Fatalf("pull 1=%v, want [DATA 1 …]", resp1)
	}
	chunk1, err := decodeAreadData(rc, resp1, 1)
	if err != nil {
		t.Fatalf("decode chunk 1: %v", err)
	}
	rc.mu.Lock()
	rc.opToAgent.WriteString(part2)
	rc.mu.Unlock()
	resp2 := logicalPoll(t, s, rc, base.Add(20*time.Millisecond))
	if len(resp2) < 2 || resp2[0] != "DATA 2" {
		t.Fatalf("pull 2=%v, want [DATA 2 …]", resp2)
	}
	chunk2, err := decodeAreadData(rc, resp2, 2)
	if err != nil {
		t.Fatalf("decode chunk 2: %v", err)
	}

	// The transport outage lasts far past every timer; then requests
	// resume: a fresh poll re-sends the oldest retained chunk (the gap the
	// agent may still be missing) and a retried nonce re-answers from the
	// cache. Both are byte-identical repeats of data the agent already has.
	resume := base.Add(45 * time.Second)
	resend := logicalPoll(t, s, rc, resume)
	if len(resend) < 2 || resend[0] != "DATA 1" {
		t.Fatalf("post-pause poll=%v, want re-sent [DATA 1 …]", resend)
	}
	resendChunk, err := decodeAreadData(rc, resend, 1)
	if err != nil {
		t.Fatalf("decode re-sent chunk: %v", err)
	}
	// A whole-path poll right after the pause repeats the same chunk again
	// (healthy recovery after an outage re-sends what the agent may have
	// missed) — allowed to repeat, never allowed to corrupt.
	retried := s.proxyAgentExchange(axchgReadArgs(rc.sessionKey, cid, 77, 0), resume.Add(time.Second), nil)
	arrivals := []arrival{
		{1, chunk1},
		{2, chunk2},
		{1, resendChunk},
	}
	if len(retried) >= 3 && strings.HasPrefix(retried[1], "DATA ") {
		seq, chunk := mustAnyChunk(t, rc, retried)
		arrivals = append(arrivals, arrival{seq, chunk})
	}

	// Agent side: everything except the first in-order copy is a duplicate
	// and must apply exactly once. ACKs resume after the writes complete.
	applied := applyInOrder(t, arrivals)
	if !bytes.Equal(applied, []byte(part1+part2)) {
		t.Fatalf("target stream after pause+repeats=%q, want %q", applied, part1+part2)
	}

	rc.mu.Lock()
	rc.applyReadAck(2, resume.Add(2*time.Second))
	rc.mu.Unlock()
	if resp := logicalPoll(t, s, rc, resume.Add(2*time.Second)); len(resp) != 1 || resp[0] != "EMPTY" {
		t.Fatalf("post-ack poll=%v, want [EMPTY]", resp)
	}
}

// arrival is one agent-side chunk arrival: the seq the server assigned and
// the decoded payload, in wire arrival order (duplicates and gaps allowed).
type arrival struct {
	seq  uint64
	data []byte
}

// applyInOrder models the agent's reorder buffer + target writer: unique
// contiguous seqs starting at 1 are appended to the target stream, every
// duplicate or gap-stranded copy is dropped. Returns the delivered byte
// stream — what the target actually received.
func applyInOrder(t *testing.T, arrivals []arrival) []byte {
	t.Helper()
	var out bytes.Buffer
	pending := make(map[uint64][]byte)
	next := uint64(1)
	for _, a := range arrivals {
		if a.seq < next {
			continue // already delivered to the target
		}
		if _, dup := pending[a.seq]; dup {
			continue // repeat of a chunk still waiting for its gap
		}
		pending[a.seq] = a.data
		for {
			data, ok := pending[next]
			if !ok {
				break
			}
			out.Write(data)
			delete(pending, next)
			next++
		}
	}
	return out.Bytes()
}

// mustChunk decodes the DATA <expected> payload of an [ACK …, DATA …] axchg
// response, failing the test on a mismatch.
func mustChunk(t *testing.T, rc *reverseConn, resp []string, expected uint64) []byte {
	t.Helper()
	chunk, err := decodeAxchgData(rc, resp, expected)
	if err != nil {
		t.Fatalf("decode axchg chunk %d from %v: %v", expected, resp[:min(2, len(resp))], err)
	}
	return chunk
}

// mustAnyChunk decodes the DATA payload of an axchg response, returning the
// server-assigned seq together with the plaintext.
func mustAnyChunk(t *testing.T, rc *reverseConn, resp []string) (uint64, []byte) {
	t.Helper()
	var seq uint64
	if _, err := fmt.Sscanf(resp[1], "DATA %x", &seq); err != nil {
		t.Fatalf("parse axchg read head %q: %v", resp[1], err)
	}
	return seq, mustChunk(t, rc, resp, seq)
}
