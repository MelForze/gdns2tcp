package dnsserver

import (
	"encoding/base32"
	"fmt"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditUnknownCommandsBounded(t *testing.T) {
	s, err := New(Config{Domain: "audit.test", Secret: "audit-only", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	for i := 0; i < 10000; i++ {
		answer := s.handleTXT(fmt.Sprintf("unknown%d.audit.test.", i), "127.0.0.1")
		if answer[0] != "Unknown gdns2tcp command." {
			t.Fatal(answer)
		}
	}
	if got := len(s.metrics.commands); got > 100 {
		t.Fatalf("10000 unauthenticated unknown commands retained %d metric keys; expected a bounded known-command set", got)
	}
}

func TestAuditFilenameCaseMangling(t *testing.T) {
	for _, command := range []string{"dinit", "uinit"} {
		t.Run(command, func(t *testing.T) {
			s := newTestServer(t)
			name := "sample.bin"
			if command == "dinit" {
				if err := os.WriteFile(filepath.Join(s.dataDir, name), []byte("sample"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"abcd1234"}
			if command == "uinit" {
				args = append(args, "1", "180", "base32")
			}
			args = append(args, filenameLabels(t, name)...)
			query := signedName(command, args)
			// Check uppercase first so no successful init state can mask filename decoding.
			upper := s.handleTXT(strings.ToUpper(query), "127.0.0.1")
			lower := s.handleTXT(query, "127.0.0.1")
			if strings.Join(upper, "") != strings.Join(lower, "") {
				t.Fatalf("same signed request: uppercase=%v lowercase=%v", upper, lower)
			}
		})
	}
}

func TestAuditAxchgACKCaseMangling(t *testing.T) {
	for _, marker := range []string{"a-1", "A-1"} {
		t.Run(marker, func(t *testing.T) {
			s := proxyTestServer(t)
			op, peer := net.Pipe()
			defer peer.Close()
			cid, rc := newReverseTestTunnel(t, s, op)
			defer s.reverseCloseConn(cid, rc, "audit end")
			rc.mu.Lock()
			rc.outbound[1] = outboundProxyResponse{plainBytes: 1, segments: []string{"DATA 1", "dummy"}}
			rc.outboundPlainBytes = 1
			rc.seqOpToA = 1
			rc.opClosed = true
			rc.mu.Unlock()
			args := []string{cid, "0", marker, "1", protocol.SessionMAC(rc.sessionKey, "axchg", 1)}
			out := s.proxyAgentExchange(args, time.Now(), nil)
			if rc.readAck != 1 || len(rc.outbound) != 0 {
				t.Fatalf("ACK not applied: ack=%d retained=%d response=%v", rc.readAck, len(rc.outbound), out)
			}
		})
	}
}

func TestAuditAxchgTCPMarkerCaseMangling(t *testing.T) {
	for _, marker := range []string{"x-tcp", "X-TCP"} {
		t.Run(marker, func(t *testing.T) {
			s := proxyTestServer(t)
			op, peer := net.Pipe()
			defer peer.Close()
			cid, rc := newReverseTestTunnel(t, s, op)
			defer s.reverseCloseConn(cid, rc, "audit end")
			// Sequence 2 is buffered out of order, avoiding a blocking net.Pipe Write.
			ct := gproxy.SealChunk(rc.aead, gproxy.DirClientToServer, 2, rc.codec.Load().Encode([]byte("reply")))
			encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(ct)
			args := []string{cid, "2", encoded, marker, "a-0", "1", protocol.SessionMAC(rc.sessionKey, "axchg", 1)}
			out := s.proxyAgentExchange(args, time.Now(), nil)
			if out[0] != "ACK 2" {
				t.Fatalf("TCP marker %q rejected a valid encrypted write: %v", marker, out)
			}
		})
	}
}
