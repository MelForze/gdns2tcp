package main

// Pins the OPT-011 adaptive-upload promise: a chunk whose DNS queries are
// dropped long enough to exhaust the resolver's own retries is retried at
// the chunk level (with backoff) instead of failing the whole upload. The
// UDP proxy below silently drops only uchunk queries for a window — init
// queries (.uinit) pass through, so the transfer reaches the chunk phase
// under "rate limiting" and must still complete byte-exact.

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// qnameString extracts the question QNAME from a wire-format DNS query.
func qnameString(q []byte) string {
	var sb strings.Builder
	pos := 12
	for pos < len(q) {
		l := int(q[pos])
		if l == 0 || l&0xC0 != 0 {
			break
		}
		pos++
		if pos+l > len(q) {
			break
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(q[pos : pos+l])
		pos += l
	}
	return sb.String()
}

func TestUploadFileRetriesRateLimitedChunks(t *testing.T) {
	dataDir := t.TempDir()
	ip, port := startEmbeddedServer(t, newServerCfg(t, dataDir))

	proxyConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyConn.Close()
	proxyPort := proxyConn.LocalAddr().(*net.UDPAddr).Port

	dropUntil := time.Now().Add(900 * time.Millisecond)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := proxyConn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			if strings.HasSuffix(qnameString(q), ".u.files.test") && time.Now().Before(dropUntil) {
				continue // simulate resolver rate limiting for chunk queries
			}
			go func(q []byte, addr net.Addr) {
				c, err := net.Dial("udp", net.JoinHostPort(ip, port))
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write(q); err != nil {
					return
				}
				resp := make([]byte, 65535)
				n, err := c.Read(resp)
				if err != nil {
					return
				}
				_, _ = proxyConn.WriteTo(resp[:n], addr)
			}(q, addr)
		}
	}()

	filename := "rate-limited.bin"
	inputPath := filepath.Join(t.TempDir(), filename)
	inputContent := bytes.Repeat([]byte("rate-limited chunk payload."), 150) // ~4 KiB
	if err := os.WriteFile(inputPath, inputContent, 0o600); err != nil {
		t.Fatalf("setup input file: %v", err)
	}

	resolver := &txtResolver{server: "127.0.0.1", port: strconv.Itoa(proxyPort), retries: 3}
	uploadCfg := config{
		domain:    "files.test",
		pass:      "integration-test-secret",
		inFile:    inputPath,
		chunkSize: 60,
		retries:   3,
		dnsServer: "127.0.0.1",
		dnsPort:   strconv.Itoa(proxyPort),
	}
	if err := uploadFile(resolver, uploadCfg); err != nil {
		t.Fatalf("uploadFile should survive rate-limited chunks via chunk-level retry: %v", err)
	}
	stored, err := os.ReadFile(filepath.Join(dataDir, filename))
	if err != nil {
		t.Fatalf("uploaded file not found: %v", err)
	}
	if !bytes.Equal(stored, inputContent) {
		t.Fatal("uploaded content mismatch after rate-limited transfer")
	}
}
