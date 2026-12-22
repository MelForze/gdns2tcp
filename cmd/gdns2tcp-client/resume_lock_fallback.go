//go:build !linux && !darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const lockStaleAge = 5 * time.Minute

// The released file-client matrix is Linux/macOS. Keep other builds usable
// with a portable exclusive-create fallback; Unix builds use advisory locks,
// which are automatically released after a crash.
type resumeFileLock struct {
	path string
	file *os.File
}

// A short blocking slice retains the portable implementation's stale-owner
// recovery, while the context-aware caller can cancel between slices.
func tryResumeFileLock(path string) (*resumeFileLock, error) {
	return acquireResumeFileLockUntil(path, false, time.Now().Add(10*time.Millisecond))
}

func acquireResumeFileLock(path string, nonBlocking bool) (*resumeFileLock, error) {
	const maxWait = 30 * time.Second
	return acquireResumeFileLockUntil(path, nonBlocking, time.Now().Add(maxWait))
}

func acquireResumeFileLockUntil(path string, nonBlocking bool, deadline time.Time) (*resumeFileLock, error) {
	lockPath := path + ".owner"
	for {
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("timed out waiting for resume lock %s: %w", lockPath, os.ErrDeadlineExceeded)
		}
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err == nil {
			return &resumeFileLock{path: lockPath, file: f}, nil
		}
		if !errors.Is(err, os.ErrExist) || nonBlocking {
			return nil, err
		}
		// If the lock file is older than lockStaleAge, the holder likely
		// crashed without cleaning up. Rename atomically so that a concurrent
		// acquirer cannot lose a valid lock between our Stat and Remove.
		if info, statErr := os.Stat(lockPath); statErr == nil {
			if time.Since(info.ModTime()) > lockStaleAge {
				stale := lockPath + ".stale"
				if os.Rename(lockPath, stale) == nil {
					_ = os.Remove(stale)
					continue
				}
			}
		}
		delay := time.Until(deadline)
		if delay > 100*time.Millisecond {
			delay = 100 * time.Millisecond
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
}

func (l *resumeFileLock) release() error {
	if l == nil {
		return nil
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	return os.Remove(l.path)
}
