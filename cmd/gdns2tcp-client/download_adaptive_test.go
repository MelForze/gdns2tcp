package main

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A recursive DNS intermediary may accept a short probe yet reject downloads
// above its concurrency budget. A fixed worker count exhausts batch retries;
// a controller must reduce pressure and still publish the exact original file.
func TestDownloadAdaptsToDNSConcurrencyLimit(t *testing.T) {
	dataDir := t.TempDir()
	payload := make([]byte, 6000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "limited.bin"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	ip, port := startEmbeddedServer(t, newServerCfg(t, dataDir))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	active, peak, failures := 0, 0, 0
	var overloadUntil time.Time
	proxy := &dns.Server{PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		isData := strings.Contains(q.Question[0].Name, ".d.")
		var resp *dns.Msg
		if isData {
			mu.Lock()
			active++
			peak = max(peak, active)
			if active > 2 {
				// A resolver's overload persists beyond one rejected packet.
				overloadUntil = time.Now().Add(time.Second)
			}
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			overload := time.Now().Before(overloadUntil)
			if overload {
				failures++
			}
			mu.Unlock()
			if overload {
				resp = new(dns.Msg)
				resp.SetRcode(q, dns.RcodeServerFailure)
			}
		}
		if resp == nil {
			client := &dns.Client{Net: "udp", Timeout: time.Second}
			var err error
			resp, _, err = client.Exchange(q, net.JoinHostPort(ip, port))
			if err != nil {
				resp = nil
			}
		}
		if isData {
			// The client may send a replacement as soon as the reply arrives,
			// before this handler returns. Stop counting completed work first.
			mu.Lock()
			active--
			mu.Unlock()
		}
		if resp != nil {
			_ = w.WriteMsg(resp)
		}
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = proxy.ActivateAndServe() }()
	t.Cleanup(func() { _ = proxy.Shutdown(); <-done })
	host, p, _ := net.SplitHostPort(pc.LocalAddr().String())
	r := &txtResolver{server: host, port: p, retries: 3, timeout: time.Second}
	defer r.close()
	out := filepath.Join(t.TempDir(), "download.bin")
	cfg := config{domain: "files.test", pass: "integration-test-secret", filename: "limited.bin", outFile: out,
		batch: 1, parallelism: 8, maxDownloadBytes: 1000000, noResume: true}
	// Re-run until overload demonstrably fires: on a very fast (or very
	// heavily loaded) harness host the adaptive client can sometimes beat
	// itself below the fake resolver's 3-concurrent gate on the first try,
	// which worked in isolation but flaked in the shared suite. Retrying a
	// few times removes that machine-kind dependence without weakening the
	// assertions — the last attempt still must publish exact bytes and
	// never exceed the configured parallelism.
	const maxAttempts = 4
	for attempt := 1; ; attempt++ {
		if err := downloadFile(r, cfg); err != nil {
			t.Fatalf("download must recover from DNS concurrency limit: %v", err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("downloaded bytes differ")
		}
		mu.Lock()
		ok := failures > 0
		peakNow := peak
		mu.Unlock()
		if ok {
			break
		}
		if attempt == maxAttempts {
			t.Fatalf("test never exercised DNS overload in %d attempts (peak=%d)", maxAttempts, peakNow)
		}
		_ = os.Remove(out)
	}
	mu.Lock()
	defer mu.Unlock()
	if peak > 8 {
		t.Fatalf("exceeded configured concurrency: %d", peak)
	}
}
