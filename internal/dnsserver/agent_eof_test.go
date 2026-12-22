package dnsserver

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
)

func TestAgentEOFKeepsOperatorRequestDirection(t *testing.T) {
	s := proxyTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	op, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer op.Close()
	cid, rc := newReverseTestTunnel(t, s, op)
	defer s.reverseCloseConn(cid, rc, "test done")
	rc.seqAgentIn = 3
	args := []string{cid, "3", protocol.SessionMAC(rc.sessionKey, "aeof", 3)}
	query := protocol.JoinName(testDomain, "aeof", args)
	rc.operatorWritesInFlight.Add(1)
	if got := s.handleTXT(query, "127.0.0.1"); got[0] != "ERR retry" {
		t.Fatalf("FIN overtook payload write: %v", got)
	}
	rc.operatorWritesInFlight.Add(-1)
	wrong := append([]string{}, args...)
	wrong[2] = "invalid"
	if got := s.handleTXT(protocol.JoinName(testDomain, "aeof", wrong), "127.0.0.1"); got[0] != authFailedResponse {
		t.Fatalf("unauthenticated FIN: %v", got)
	}
	for range 2 {
		if got := s.handleTXT(strings.ToUpper(query), "127.0.0.1"); got[0] != "OK" {
			t.Fatalf("aeof: %v", got)
		}
	}
	if got := s.applyAxchgWrite(rc, 4, []string{"invalid"}, time.Now()); got != "ERR closed" {
		t.Fatalf("new write after FIN accepted for decoding: %s", got)
	}
	_ = peer.SetDeadline(time.Now().Add(time.Second))
	_ = op.SetDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("operator response direction must end with EOF, got %v", err)
	}
	if _, err := peer.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if _, err := io.ReadFull(op, b); err != nil || string(b) != "request" {
		t.Fatalf("opposite direction lost: %q %v", b, err)
	}
}
