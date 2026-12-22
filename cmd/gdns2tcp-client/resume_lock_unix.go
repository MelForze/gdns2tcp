//go:build linux || darwin

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

type resumeFileLock struct {
	file *os.File
}

func tryResumeFileLock(path string) (*resumeFileLock, error) {
	return acquireResumeFileLock(path, true)
}

// acquireResumeFileLock takes an exclusive advisory flock on path.
//
// Inode re-verification (audit M1b.2 / F-3): after the flock succeeds we
// re-stat the PATH and retry if it no longer backs the inode we locked.
// Without this, a success-path unlink-while-holding (resumeCache.releaseLock)
// would let a blocking acquirer parked on the old inode proceed on an
// unlinked lock while a third process locks the fresh path - two holders,
// mutual exclusion broken. On mismatch a blocking acquirer loops onto the
// current path (converges in one or two iterations); a non-blocking one
// reports the standard busy error so callers skip.
func acquireResumeFileLock(path string, nonBlocking bool) (*resumeFileLock, error) {
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		op := unix.LOCK_EX
		if nonBlocking {
			op |= unix.LOCK_NB
		}
		if err := unix.Flock(int(f.Fd()), op); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, os.ErrDeadlineExceeded
			}
			return nil, err
		}
		var locked, current unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &locked); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := unix.Stat(path, &current); err != nil || locked.Ino != current.Ino || locked.Dev != current.Dev {
			_ = f.Close()
			if nonBlocking {
				return nil, os.ErrDeadlineExceeded
			}
			continue
		}
		return &resumeFileLock{file: f}, nil
	}
}

func (l *resumeFileLock) release() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return closeErr
}
