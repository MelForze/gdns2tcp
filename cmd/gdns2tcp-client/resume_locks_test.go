//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReleaseLockUnlinksLockFile guards audit F-3: a finished transfer must
// not leave <dir>.lock behind. The unlink happens while the flock is held
// and acquireResumeFileLock re-verifies the inode, so a blocking acquirer
// parked on the old lock can never pair with a third process's fresh one.
func TestReleaseLockUnlinksLockFile(t *testing.T) {
	root := t.TempDir()
	c := newResumeCache(root, "example.com", "file.bin", true)
	if err := c.acquireLock(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.lockPath); err != nil {
		t.Fatalf("lock file missing while held: %v", err)
	}
	if err := c.releaseLock(); err != nil {
		t.Fatalf("releaseLock: %v", err)
	}
	if _, err := os.Stat(c.lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file left behind after release: %v", err)
	}
	// A fresh acquire must work on the recreated path.
	c2 := newResumeCache(root, "example.com", "file.bin", true)
	if err := c2.acquireLock(); err != nil {
		t.Fatalf("re-acquire after unlink: %v", err)
	}
	_ = c2.releaseLock()
}

// TestPruneResumeCacheRemovesOrphanLocks guards the F-3 prune pass: orphan
// per-entry locks (dir gone, older than TTL, flock acquirable) are removed;
// held, fresh, and live-entry locks are kept. Shape-checked against the
// 16-hex resume id so unrelated *.lock files are never touched.
func TestPruneResumeCacheRemovesOrphanLocks(t *testing.T) {
	root := t.TempDir()
	ttl := time.Hour
	stale := time.Now().Add(-2 * ttl)

	// 1. orphan + stale + dir gone + flock free → removed
	orphanID := "0e6153d7cc5400df"
	orphan := filepath.Join(root, orphanID+".lock")
	if err := os.WriteFile(orphan, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(orphan, stale, stale); err != nil {
		t.Fatal(err)
	}

	// 2. orphan + stale + dir gone + HELD → kept
	heldID := "130b1e9bd051c550"
	held := filepath.Join(root, heldID+".lock")
	if err := os.WriteFile(held, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(held, stale, stale); err != nil {
		t.Fatal(err)
	}
	heldLock, err := acquireResumeFileLock(held, true)
	if err != nil {
		t.Fatal(err)
	}
	defer heldLock.release()

	// 3. fresh + dir gone → kept
	freshID := "24dcf8edbd4292b8"
	fresh := filepath.Join(root, freshID+".lock")
	if err := os.WriteFile(fresh, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. stale + dir EXISTS → kept
	liveID := "40ef6378212de899"
	live := filepath.Join(root, liveID+".lock")
	if err := os.WriteFile(live, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(live, stale, stale); err != nil {
		t.Fatal(err)
	}
	liveDir := filepath.Join(root, liveID)
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(liveDir)

	// 5. stale + dir gone + NOT a resume id → kept
	alien := filepath.Join(root, "unrelated-name.lock")
	if err := os.WriteFile(alien, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(alien, stale, stale); err != nil {
		t.Fatal(err)
	}

	if err := pruneResumeCache(root, 1<<20, ttl); err != nil {
		t.Fatalf("prune: %v", err)
	}

	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan stale lock not removed: %v", err)
	}
	if _, err := os.Stat(held); err != nil {
		t.Fatalf("held lock removed: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh lock removed: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("live-entry lock removed: %v", err)
	}
	if _, err := os.Stat(alien); err != nil {
		t.Fatalf("non-resume-id lock removed: %v", err)
	}
}

// TestIsResumeID guards the orphan-lock shape check.
func TestIsResumeID(t *testing.T) {
	for value, want := range map[string]bool{
		"0e6153d7cc5400df":  true,
		"24dcf8edbd4292b8":  true,
		"":                  false,
		"short":             false,
		"0e6153d7cc5400df0": false,
		"0E6153D7CC5400DF":  false,
		"0e6153d7cc5400zz":  false,
		".quota.lock":       false,
	} {
		if got := isResumeID(value); got != want {
			t.Fatalf("isResumeID(%q)=%v, want %v", value, got, want)
		}
	}
}
