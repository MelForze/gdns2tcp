//go:build !linux && !darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditFallbackRenameFailureHonorsTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entry.lock")
	first, err := acquireResumeFileLock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	// Simulate a transfer that has held its lock longer than five minutes.
	past := time.Now().Add(-lockStaleAge - time.Second)
	if err := os.Chtimes(path+".owner", past, past); err != nil {
		t.Fatal(err)
	}
	// Force Rename to fail on every platform. An open lock on Windows also
	// rejects Rename because os.OpenFile does not enable FILE_SHARE_DELETE.
	if err := os.Mkdir(path+".owner.stale", 0700); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		second, err := acquireResumeFileLockUntil(path, false, time.Now().Add(150*time.Millisecond))
		if second != nil {
			_ = second.release()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected acquisition")
		}
	case <-time.After(time.Second):
		t.Fatal("acquire exceeded its deadline after failed stale Rename")
	}
}
