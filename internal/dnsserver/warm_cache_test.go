package dnsserver

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWarmCacheDoesNotReserveBuildOrCreateSnapshot(t *testing.T) {
	data := []byte("a cached file should not need a second build reservation")
	s := newTestServer(t, func(cfg *Config) { cfg.CacheMaxBytes = cacheBuildReservation(int64(len(data))) })
	path := filepath.Join(s.dataDir, "cached.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	key, first, err := s.prepareDownloadCache(path, info, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The active spool consumes part of the entire build budget. A second
	// full reservation cannot fit and must not be needed for a cache hit.
	key2, second, err := s.prepareDownloadCache(path, info, time.Now())
	if err != nil {
		t.Fatalf("warm hit tried to reserve another build: %v", err)
	}
	if key != key2 || first.spoolFile != second.spoolFile {
		t.Fatal("warm hit rebuilt the spool")
	}
	s.mu.Lock()
	active := s.downloadCache[key].active
	reserved := s.downloadCacheReserved
	s.mu.Unlock()
	if active != 2 || reserved != 0 {
		t.Fatalf("active=%d reserved=%d", active, reserved)
	}
	// A hit must not even attempt to create a temporary source file.
	originalDir := s.cacheDir
	s.cacheDir = filepath.Join(t.TempDir(), "does-not-exist")
	if _, _, err := s.prepareDownloadCache(path, info, time.Now()); err != nil {
		t.Fatalf("warm hit attempted filesystem build: %v", err)
	}
	s.cacheDir = originalDir
	entries, err := os.ReadDir(s.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if len(entry.Name()) >= len(".gdns2tcp-source-") && entry.Name()[:len(".gdns2tcp-source-")] == ".gdns2tcp-source-" {
			t.Fatal("warm hit left a snapshot")
		}
	}
}
