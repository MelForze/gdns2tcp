package dnsserver

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
)

func TestAxchgBudgetSlicesRetainedCiphertextWithoutRedrain(t *testing.T) {
	s := proxyTestServer(t)
	op, remote := net.Pipe()
	defer op.Close()
	defer remote.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	payload := make([]byte, 5000)
	rand.Read(payload)
	rc.opToAgent.Write(payload)
	args := axchgReadArgs(rc.sessionKey, cid, 1, 0)
	full := s.proxyAgentExchange(args, time.Now(), nil)
	if len(full) < 3 {
		t.Fatalf("response=%v", full)
	}
	original := strings.Join(full[2:], "")
	var assembled strings.Builder
	for off := 0; off < len(original); {
		a := append([]string{}, args[:2]...)
		a = append(a, fmt.Sprintf("r-100-%x", off))
		a = append(a, args[2:]...)
		resp := s.proxyAgentExchange(a, time.Now(), nil)
		if len(resp) < 3 || !strings.HasPrefix(resp[1], "PART 1 ") {
			t.Fatalf("expected bounded PART response; head=%v", resp[:min(2, len(resp))])
		}
		fields := strings.Fields(resp[1])
		gotOff, _ := strconv.ParseInt(fields[2], 16, 64)
		total, _ := strconv.ParseInt(fields[3], 16, 64)
		if int(gotOff) != off || int(total) != len(original) {
			t.Fatal("fragment metadata mismatch")
		}
		part := strings.Join(resp[2:], "")
		if len(part) > 256 || len(part) == 0 {
			t.Fatalf("part size=%d", len(part))
		}
		assembled.WriteString(part)
		off += len(part)
	}
	if assembled.String() != original {
		t.Fatal("retained ciphertext changed")
	}
	if rc.seqOpToA != 1 || rc.opToAgent.Len() != 0 || len(rc.outbound) != 1 {
		t.Fatal("retry drained or dropped retained bytes")
	}
	decoded, err := decodeAreadData(rc, append([]string{"DATA 1"}, assembled.String()), 1)
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("decode=%v", err)
	}
}

func TestAxchgBudgetContinuationSurvivesResponseCacheEviction(t *testing.T) {
	s := proxyTestServer(t)
	op, remote := net.Pipe()
	defer op.Close()
	defer remote.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	raw := make([]byte, 3000)
	rand.Read(raw)
	rc.opToAgent.Write(raw)
	// Two outstanding sequences: after eviction the generic retry selects 1,
	// but this continuation must still fetch ciphertext for sequence 2.
	for n := uint64(1); n <= 2; n++ {
		args := axchgReadArgs(rc.sessionKey, cid, n, 0)
		a := append([]string{}, args[:2]...)
		a = append(a, "r-400-0")
		a = append(a, args[2:]...)
		s.proxyAgentExchange(a, time.Now(), nil)
	}
	want := strings.Join(rc.outbound[2].segments[1:], "")
	delete(rc.responseCache, 2)
	args := axchgReadArgs(rc.sessionKey, cid, 2, 0)
	a := append([]string{}, args[:2]...)
	a = append(a, "r-100-100-2")
	a = append(a, args[2:]...)
	resp := s.proxyAgentExchange(a, time.Now(), nil)
	if len(resp) < 3 || resp[1] != fmt.Sprintf("PART 2 100 %x", len(want)) {
		t.Fatalf("continuation lost retained seq: %v", resp[:min(2, len(resp))])
	}
	if strings.Join(resp[2:], "") != want[256:min(512, len(want))] {
		t.Fatal("wrong ciphertext fragment")
	}
}

func TestProxyPollNegotiatesV3WithoutChangingV2Replies(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now()
	for _, version := range []string{"v2", "v3"} {
		payload := []string{"0123456789abcdef", version}
		timestamp := protocol.CurrentTimestamp(now)
		args := append(append([]string{}, payload...), timestamp, protocol.AuthToken(testSecret, testDomain, "apoll", timestamp, payload))
		got := s.proxyAgentPoll(args, now, "127.0.0.1")
		want := "EMPTY"
		if version == "v3" {
			want = "V3 EMPTY"
		}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("version %s: %v", version, got)
		}
	}
}
