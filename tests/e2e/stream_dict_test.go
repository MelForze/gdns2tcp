package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// safeBuf collects agent stderr while the process writes it (bytes.Buffer
// is not safe for concurrent read during write).
type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestStreamDictDownload is the binary-level proof of the A5 path: a real
// agent with -zstd-stream-dict downloads a schema-stationary payload larger
// than the warmup threshold through the DNS tunnel, and must (a) reproduce
// it byte-exactly over the wire and (b) actually arm the per-stream
// dictionary — the "per-stream dictionary armed" log line is what the wire
// switch fires after the adict acks, so without it the SHA check alone
// would also pass a stream that silently never adapted.
func TestStreamDictDownload(t *testing.T) {
	const secret = "e2e-adict-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	// Schema-stationary generator: the A5 content class (JSON-ish lines
	// with varying ids), deterministic so both sides can hash it.
	const total = 512 << 10 // > gproxy.StreamDictWarmup
	var payload bytes.Buffer
	for i := 0; payload.Len() < total; i++ {
		payload.Write(schemaPayloadLine(i))
	}
	want := sha256.Sum256(payload.Bytes())

	// Target: serves the payload once per connection and closes.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, _ = c.Write(payload.Bytes())
				_ = c.Close()
			}(conn)
		}
	}()

	var agLog safeBuf
	agent := exec.Command(bin(t, "gdns2tcp-client-proxy"),
		"-d", "files.example.com", "-p", secret,
		"-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort),
		"-poll-min", "20ms", "-poll-max", "100ms",
		"-max-conn", "4", "-retries", "5",
		"-zstd-stream-dict")
	agent.Stderr = &agLog
	if err := agent.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	})

	var op net.Conn
	deadline := time.Now().Add(30 * time.Second)
	for {
		op, err = socks5ConnectE2E(s.socksAdr, secret, target.Addr().String())
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SOCKS connect never succeeded: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	defer op.Close()

	got := make([]byte, len(payload.Bytes()))
	_ = op.SetReadDeadline(time.Now().Add(120 * time.Second))
	if _, err := io.ReadFull(op, got); err != nil {
		t.Fatalf("download read: %v\nagent log:\n%s", err, agLog.String())
	}
	sum := sha256.Sum256(got)
	if sum != want {
		t.Fatalf("SHA mismatch: want=%s got=%s", hex.EncodeToString(want[:8]), hex.EncodeToString(sum[:8]))
	}
	if !strings.Contains(agLog.String(), "per-stream dictionary armed") {
		t.Fatalf("A5 never armed — the adict path did not fire.\nagent log:\n%s", agLog.String())
	}
}

// schemaPayloadLine renders one deterministic schema-stationary line.
func schemaPayloadLine(i int) []byte {
	return []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.example.com","ts":"2026-11-29T00:00:00Z"}`+"\n", uint64(i)*2654435761, i, i%97))
}
