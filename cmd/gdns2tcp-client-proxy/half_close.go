package main

import (
	"sync/atomic"
	"time"
)

// A half-close grace is idle time, not a response-duration limit. Pending
// target bytes remain live until their DNS delivery has been acknowledged.
type halfCloseActivity struct {
	closedAt      atomic.Int64
	lastData      atomic.Int64
	pendingWrites atomic.Int64
	pendingReads  atomic.Int64 // operator bytes queued for the target writer
}

func (a *halfCloseActivity) idle(now time.Time, grace time.Duration) bool {
	closed := a.closedAt.Load()
	if closed == 0 || a.pendingWrites.Load() != 0 || a.pendingReads.Load() != 0 {
		return false
	}
	if last := a.lastData.Load(); last > closed {
		closed = last
	}
	return now.Sub(time.Unix(0, closed)) > grace
}
