package main

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUploadAdaptiveDrainsLastJobs(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var mu sync.Mutex
	attempts := map[int]int{}
	seen := map[int]bool{}
	total := 0
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				name := qnameString(q)
				labels := strings.Split(name, ".")
				value := "base32"
				fail := false
				if strings.Contains(name, ".uinit.") {
					mu.Lock()
					total, _ = strconv.Atoi(labels[1])
					mu.Unlock()
					value = "Ready to file uploading"
				} else if strings.Contains(name, ".u.") {
					index, _ := strconv.Atoi(labels[1])
					mu.Lock()
					attempts[index]++
					fail = attempts[index] == 1
					if !fail {
						seen[index] = true
					}
					value = strconv.Itoa(index)
					if len(seen) == total {
						value = "-1"
					}
					mu.Unlock()
					time.Sleep(150 * time.Millisecond)
				} else if labels[0] == "EnCoDiNg" {
					value = "base64"
				}
				resp := makeTXTResp(binary.BigEndian.Uint16(q), value)
				if fail {
					resp[3] |= 2
				}
				_, _ = c.WriteTo(resp, addr)
			}()
		}
	}()
	data := make([]byte, 4096)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(c.LocalAddr().String())
	r := &txtResolver{server: host, port: port, retries: 1, timeout: time.Second}
	defer r.close()
	done := make(chan error, 1)
	go func() {
		done <- uploadFile(r, config{domain: "files.test", pass: "test-secret", inFile: path, chunkSize: 180, parallelism: 4})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != total {
			t.Fatalf("acked=%d total=%d", len(seen), total)
		}
	case <-time.After(12 * time.Second):
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("adaptive upload stranded last jobs: acked=%d total=%d", len(seen), total)
	}
}

func TestUploadLimiterTransfersSlotsAndStopsWaiters(t *testing.T) {
	l := newUploadLimiter(1)
	if !l.acquire() {
		t.Fatal("first acquisition failed")
	}
	l.set(1)
	done := make(chan bool, 1)
	go func() { done <- l.acquire() }()
	l.release()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("slot not transferred")
		}
	case <-time.After(time.Second):
		t.Fatal("last job stuck")
	}
	go func() { done <- l.acquire() }()
	l.stop()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("stopped limiter acquired")
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not wake waiter")
	}
	l.release()
}

func TestUploadLimiterIncreasingLimitWakesWaiter(t *testing.T) {
	l := newUploadLimiter(1)
	if !l.acquire() {
		t.Fatal("first acquisition failed")
	}
	done := make(chan bool, 1)
	go func() { done <- l.acquire() }()
	l.set(2)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("increased limit rejected")
		}
	case <-time.After(time.Second):
		t.Fatal("limit recovery did not wake waiter")
	}
	l.release()
	l.release()
	l.stop()
}

func TestUploadAdaptiveLimitPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                string
		current, maximum    int
		successes, failures int64
		want                int
	}{
		{"reduce", 32, 64, 60, 40, 24},
		{"floor", 8, 64, 0, 10, 8},
		{"recover", 8, 64, 100, 0, 16},
		{"ceiling", 64, 64, 100, 0, 64},
		{"single worker", 1, 1, 0, 100, 1},
		{"small sample", 8, 64, 3, 0, 8},
		{"thirty percent", 32, 64, 7, 3, 32},
		{"five percent", 8, 64, 95, 5, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextUploadLimit(tc.current, tc.maximum, tc.successes, tc.failures); got != tc.want {
				t.Fatalf("next limit=%d want %d", got, tc.want)
			}
		})
	}
}
