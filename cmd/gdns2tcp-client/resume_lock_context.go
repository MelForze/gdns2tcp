package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

func resumeLockContext(ctx context.Context, path string) (*resumeFileLock, error) {
	for {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		lock, err := tryResumeFileLock(path)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, context.Cause(ctx)
		case <-timer.C:
		}
	}
}

func (c *resumeCache) acquireLockContext(ctx context.Context) error {
	if !c.enabled || c.lock != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.dir), 0700); err != nil {
		return err
	}
	lock, err := resumeLockContext(ctx, c.lockPath)
	if err == nil {
		c.lock = lock
	}
	return err
}

func (c *resumeCache) acquireQuotaLockContext(ctx context.Context) error {
	if !c.enabled || c.quotaLock != nil {
		return nil
	}
	if err := os.MkdirAll(c.root, 0700); err != nil {
		return err
	}
	lock, err := resumeLockContext(ctx, filepath.Join(c.root, ".quota.lock"))
	if err == nil {
		c.quotaLock = lock
	}
	return err
}
