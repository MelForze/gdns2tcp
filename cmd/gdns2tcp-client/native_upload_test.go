package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Exercise Go's real DNS name validation, not a mocked TXT lookup. Raw DNS
// accepts labels that LookupTXT rejects (the +zstd suffix and base64 labels
// starting or ending with a hyphen).
func TestUploadThroughNativeResolver(t *testing.T) {
	dataDir := t.TempDir()
	ip, port := startEmbeddedServer(t, newServerCfg(t, dataDir))
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
	}}
	t.Cleanup(func() { net.DefaultResolver = original })
	payload := make([]byte, 2048)
	for i := range payload {
		payload[i] = byte(i*71 + i/7)
	}
	input := filepath.Join(t.TempDir(), "native.bin")
	if err := os.WriteFile(input, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{domain: "files.test", pass: "integration-test-secret", inFile: input, chunkSize: 60, parallelism: 2}
	resolver := &txtResolver{retries: 1, timeout: time.Second}
	if err := uploadFile(resolver, cfg); err != nil {
		t.Fatalf("native resolver upload: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dataDir, "native.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("uploaded payload differs")
	}
}
