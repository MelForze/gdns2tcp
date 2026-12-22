package main

import (
	"errors"
	"testing"
	"time"
)

func TestDownloadDeadlineCancelsResumeLockWait(t *testing.T) {
	for _, quota := range []bool{false, true} {
		name := "entry"
		if quota {
			name = "quota"
		}
		t.Run(name, func(t *testing.T) {
			host, port, _, cfg := downloadFixture(t, 6000)
			cfg.noResume = false
			cfg.cacheDir = t.TempDir()
			cfg.noProgressTimeout = 120 * time.Millisecond
			held := newResumeCache(cfg.cacheDir, cfg.domain, cfg.filename, true)
			var err error
			if quota {
				err = held.acquireQuotaLock()
			} else {
				err = held.acquireLock()
			}
			if err != nil {
				t.Fatal(err)
			}
			defer held.close()
			r := &txtResolver{server: host, port: port, retries: 1, timeout: time.Second}
			defer r.close()
			done := make(chan error, 1)
			go func() { done <- downloadFile(r, cfg) }()
			select {
			case err := <-done:
				if !errors.Is(err, errDownloadNoProgress) {
					t.Fatalf("expected idle deadline, got %v", err)
				}
			case <-time.After(600 * time.Millisecond):
				_ = held.close()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("download never stopped after releasing lock")
				}
				t.Fatal("no-progress deadline did not interrupt resume lock wait")
			}
		})
	}
}
