package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"gdns2tcp/internal/protocol"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func downloadFaultProxy(t *testing.T, upstream string, fault func(*dns.Msg, *dns.Msg) bool) (string, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		client := &dns.Client{Net: "udp", Timeout: time.Second}
		resp, _, err := client.Exchange(q, upstream)
		if err != nil || fault(q, resp) {
			return
		}
		_ = w.WriteMsg(resp)
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	host, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return host, port
}

func downloadFixture(t *testing.T, size int) (string, string, []byte, config) {
	t.Helper()
	dir := t.TempDir()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fault.bin"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	host, port := startEmbeddedServer(t, newServerCfg(t, dir))
	cfg := config{domain: "files.test", pass: "integration-test-secret", filename: "fault.bin",
		outFile: filepath.Join(t.TempDir(), "result.bin"), parallelism: 1, batch: 14,
		maxDownloadBytes: 1000000, noResume: true}
	// These tests exercise transfer-path faults, not cold PBKDF/compression.
	// Prebuild the server spool before using short per-query/deadline budgets;
	// race instrumentation makes that legitimate CPU setup much slower.
	warm := &txtResolver{server: host, port: port, retries: 1, timeout: 5 * time.Second}
	labels, err := protocol.EncodeFilenameLabels(cfg.filename)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := protocol.NewSID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = warm.queryNames(authenticatedNames(cfg, "dinit", append([]string{sid}, labels...)))
	warm.close()
	if err != nil {
		t.Fatalf("warm server spool: %v", err)
	}
	return host, port, payload, cfg
}

func TestDownloadSplitsDroppedUDPWithoutTCP(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	var mu sync.Mutex
	drops, small := 0, 0
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		name := q.Question[0].Name
		if !strings.Contains(name, ".db.") && !strings.Contains(name, ".d.") {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if resp.Len() > 650 {
			drops++
			return true
		}
		small++
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 3, timeout: 40 * time.Millisecond}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("UDP-only size adaptation failed: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if drops == 0 || small == 0 {
		t.Fatalf("did not exercise both large loss and small success: %d/%d", drops, small)
	}
}

func TestDownloadRepairsFailureAfterHealthyBatches(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	cfg.batch = 1
	var mu sync.Mutex
	healthy := map[int]int{}
	last, failures := 0, 0
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		name := q.Question[0].Name
		labels := strings.Split(name, ".")
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(name, ".dinit.") && len(resp.Answer) > 0 {
			last, _ = strconv.Atoi(resp.Answer[0].(*dns.TXT).Txt[0])
			last--
		}
		if strings.Contains(name, ".d.") {
			index, _ := strconv.Atoi(labels[1])
			if index == 0 && healthy[last] == 0 {
				failures++
				resp.SetRcode(q, dns.RcodeServerFailure)
			} else if index != 0 {
				healthy[index]++
			}
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 1, timeout: time.Second}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("deferred repair failed: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if failures == 0 {
		t.Fatal("no failed batch was exercised")
	}
	for index, count := range healthy {
		if count != 1 {
			t.Fatalf("healthy chunk %d fetched %d times", index, count)
		}
	}
}

func TestDownloadShrinksTCWithTCPUnavailable(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		if resp.Len() > 650 {
			resp.Answer = nil
			resp.Truncated = true
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 1, timeout: 250 * time.Millisecond, udpOnly: true}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("TC could not be repaired without TCP: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
	if r.tcpPool != nil {
		t.Fatal("UDP-only download opened a TCP pool")
	}
}

func TestDownloadNoProgressInterruptsLongUDPReadAndResumes(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	cfg.noResume = false
	cfg.cacheDir = t.TempDir()
	cfg.noProgressTimeout = time.Second
	var mu sync.Mutex
	blocked := true
	healthyFirst := 0
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		if !strings.Contains(q.Question[0].Name, ".db.") && !strings.Contains(q.Question[0].Name, ".d.") {
			return false
		}
		labels := strings.Split(q.Question[0].Name, ".")
		from, _ := strconv.Atoi(labels[1])
		mu.Lock()
		defer mu.Unlock()
		if from >= 14 && blocked {
			return true
		}
		if from < 14 {
			healthyFirst++
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 3, timeout: 3 * time.Second}
	started := time.Now()
	err := downloadFile(r, cfg)
	r.close()
	if !errors.Is(err, errDownloadNoProgress) {
		t.Fatalf("expected no-progress deadline, got %v", err)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("deadline failed to interrupt pooled UDP read")
	}
	if _, err := os.Stat(cfg.outFile); !os.IsNotExist(err) {
		t.Fatal("incomplete output was published")
	}
	mu.Lock()
	blocked = false
	before := healthyFirst
	mu.Unlock()
	r = &txtResolver{server: host, port: port, retries: 3, timeout: time.Second}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed payload mismatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if healthyFirst != before {
		t.Fatal("resume redownloaded completed logical batch")
	}
}

func TestDownloadRepairsRotateShardPerLogicalBatch(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 60000)
	cfg.batch = 1
	cfg.shardDomains = []string{"bad.test", "files.test"}
	cfg.shardAuthDomains = []string{protocol.AuthDomain("bad.test"), protocol.AuthDomain("files.test")}
	cfg.shardLongest = "files.test"
	cfg.shardRotor = &atomic.Uint64{}
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		if strings.HasSuffix(q.Question[0].Name, ".bad.test.") {
			resp.SetRcode(q, dns.RcodeServerFailure)
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 2, timeout: time.Second}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("one healthy shard must repair every logical batch: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("shard-repaired payload mismatch: %v", err)
	}
}

func TestDownloadQueuedWorkersUseCurrentWireBudget(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 200000)
	cfg.parallelism = 64
	var mu sync.Mutex
	oversized := 0
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		if (strings.Contains(q.Question[0].Name, ".db.") || strings.Contains(q.Question[0].Name, ".d.")) && resp.Len() > 650 {
			mu.Lock()
			// Count the initial 14/7/3 discovery levels. A later deliberate
			// growth probe from one to two chunks is a separate operation.
			labels := strings.Split(q.Question[0].Name, ".")
			if len(labels) > 2 {
				if count, _ := strconv.Atoi(labels[2]); count >= 3 {
					oversized++
				}
			}
			mu.Unlock()
			return true
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 3, timeout: 200 * time.Millisecond}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Three failed size levels, initially at most eight actual DNS attempts.
	// Queued logical workers must consult the NEW budget after slot grant.
	if oversized > 32 {
		t.Fatalf("queued requests retained stale oversized budgets: %d", oversized)
	}
}

func TestDownloadUDPLargestBatchHasEnoughSplitAttempts(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	cfg.batch = 32
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool { return resp.Len() > 650 })
	r := &txtResolver{server: host, port: port, retries: 1, timeout: 80 * time.Millisecond, udpOnly: true}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("bounded sizing budget exhausted before single-chunk query: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
}

func TestDownloadUDPRelearnsSlowerHealthyRoute(t *testing.T) {
	host, port, payload, cfg := downloadFixture(t, 6000)
	var requests atomic.Int32
	host, port = downloadFaultProxy(t, net.JoinHostPort(host, port), func(q, resp *dns.Msg) bool {
		if strings.Contains(q.Question[0].Name, ".db.") || strings.Contains(q.Question[0].Name, ".d.") {
			if requests.Add(1) == 1 {
				time.Sleep(10 * time.Millisecond)
			} else {
				time.Sleep(350 * time.Millisecond)
			}
		}
		return false
	})
	r := &txtResolver{server: host, port: port, retries: 1, timeout: 2 * time.Second, udpOnly: true}
	defer r.close()
	if err := downloadFile(r, cfg); err != nil {
		t.Fatalf("learned timeout prevented recovery on a healthy slower route: %v", err)
	}
	got, err := os.ReadFile(cfg.outFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: %v", err)
	}
}
