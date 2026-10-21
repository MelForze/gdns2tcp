package dnsserver

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestArtifactLookupDoesNotTakeTransferMutex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.bin")
	if err := os.WriteFile(path, []byte("client-v1"), 0600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, func(cfg *Config) { cfg.ClientArtifacts = []ClientArtifactConfig{{Alias: "test", Path: path}} })
	// Force refresh, not just a lookup of an unchanged startup snapshot.
	if err := os.WriteFile(path, []byte("replacement-client-v2"), 0600); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	done := make(chan bool, 1)
	go func() { _, ok := s.lookupClientArtifact("test"); done <- ok }()
	select {
	case ok := <-done:
		s.mu.Unlock()
		if !ok {
			t.Fatal("replacement unavailable")
		}
	case <-time.After(100 * time.Millisecond):
		s.mu.Unlock()
		<-done
		t.Fatal("artifact filesystem operations require the transfer mutex")
	}
}

func TestUnknownArtifactAliasesDoNotRetainLocks(t *testing.T) {
	s := newTestServer(t)
	for i := 0; i < 1000; i++ {
		if _, ok := s.lookupClientArtifact(strconv.Itoa(i)); ok {
			t.Fatal("unknown artifact available")
		}
	}
	s.artifactMu.Lock()
	defer s.artifactMu.Unlock()
	if len(s.artifactLocks) != 0 {
		t.Fatalf("negative lookups retained %d alias locks", len(s.artifactLocks))
	}
}

func TestArtifactRefreshSingleflightDoesNotBlockOtherAliases(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestServer(t, func(cfg *Config) {
		cfg.ClientArtifacts = []ClientArtifactConfig{{Alias: "first", Path: first}, {Alias: "second", Path: second}}
	})
	if err := os.WriteFile(first, []byte("new-first-content"), 0600); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	s.artifactReadHook = func(alias string) {
		if alias == "first" {
			if reads.Add(1) == 1 {
				close(entered)
			}
			<-release
		}
	}
	var wg sync.WaitGroup
	results := make(chan bool, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, ok := s.lookupClientArtifact("first"); results <- ok }()
	}
	<-entered
	other := make(chan bool, 1)
	go func() { _, ok := s.lookupClientArtifact("second"); other <- ok }()
	select {
	case ok := <-other:
		if !ok {
			t.Error("second artifact unavailable")
		}
	case <-time.After(time.Second):
		t.Error("one refresh blocked a different alias")
	}
	transfer := make(chan int, 1)
	go func() { s.mu.Lock(); n := len(s.downloads); s.mu.Unlock(); transfer <- n }()
	select {
	case <-transfer:
	case <-time.After(time.Second):
		t.Error("refresh blocked file transfers")
	}
	close(release)
	wg.Wait()
	close(results)
	for ok := range results {
		if !ok {
			t.Error("concurrent replacement unavailable")
		}
	}
	if reads.Load() != 1 {
		t.Fatalf("replacement hashed %d times", reads.Load())
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.lookupClientArtifact("first"); ok {
		t.Fatal("deleted artifact still available")
	}
	if err := os.WriteFile(first, []byte("added again"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.lookupClientArtifact("first"); !ok {
		t.Fatal("newly added artifact unavailable")
	}
}
