package main

import "sync"

// nextUploadLimit is the existing three-second controller policy, separated
// from its ticker so recovery and exact threshold boundaries are testable.
func nextUploadLimit(current, maximum int, successes, failures int64) int {
	total := successes + failures
	if total < 4 {
		return current
	}
	floor := min(maximum, max(2, maximum/8))
	step := max(1, maximum/8)
	rate := float64(failures) / float64(total)
	if rate > .3 && current > floor {
		return max(floor, current-step)
	}
	if rate < .05 && current < maximum {
		return min(maximum, current+step)
	}
	return current
}

// uploadLimiter limits operations, not worker identities. Every release
// wakes waiting jobs even if the workers that previously held slots exited.
type uploadLimiter struct {
	mu            sync.Mutex
	cond          *sync.Cond
	limit, active int
	stopped       bool
}

func newUploadLimiter(limit int) *uploadLimiter {
	l := &uploadLimiter{limit: limit}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *uploadLimiter) acquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for !l.stopped && l.active >= l.limit {
		l.cond.Wait()
	}
	if l.stopped {
		return false
	}
	l.active++
	return true
}

func (l *uploadLimiter) release() {
	l.mu.Lock()
	l.active--
	l.cond.Broadcast()
	l.mu.Unlock()
}

func (l *uploadLimiter) set(limit int) {
	l.mu.Lock()
	l.limit = limit
	l.cond.Broadcast()
	l.mu.Unlock()
}

func (l *uploadLimiter) stop() {
	l.mu.Lock()
	l.stopped = true
	l.cond.Broadcast()
	l.mu.Unlock()
}
