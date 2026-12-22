package main

import (
	"context"
	"sync"
)

type queryWaiter struct {
	ready   chan struct{}
	granted bool
}

// Each connection occupies one position in the ring regardless of how many
// workers it has. Slots cover a single wire attempt, never retry backoff.
type fairQueryScheduler struct {
	mu            sync.Mutex
	limit, active int
	queues        map[string][]*queryWaiter
	ring          []string
}

func newFairQueryScheduler(limit int) *fairQueryScheduler {
	if limit < 1 {
		limit = 1
	}
	return &fairQueryScheduler{limit: limit, queues: make(map[string][]*queryWaiter)}
}
func (s *fairQueryScheduler) acquire(cid string, cancel <-chan struct{}) (func(), error) {
	select {
	case <-cancel:
		return nil, context.Canceled
	default:
	}
	w := &queryWaiter{ready: make(chan struct{})}
	s.mu.Lock()
	if len(s.queues[cid]) == 0 {
		s.ring = append(s.ring, cid)
	}
	s.queues[cid] = append(s.queues[cid], w)
	s.dispatchLocked()
	s.mu.Unlock()
	select {
	case <-w.ready:
		return s.release, nil
	case <-cancel:
		s.mu.Lock()
		if w.granted {
			s.active--
		} else {
			q := s.queues[cid]
			for i, item := range q {
				if item == w {
					q = append(q[:i], q[i+1:]...)
					break
				}
			}
			s.queues[cid] = q
			if len(q) == 0 {
				s.removeLocked(cid)
			}
		}
		s.dispatchLocked()
		s.mu.Unlock()
		return nil, context.Canceled
	}
}
func (s *fairQueryScheduler) removeLocked(cid string) {
	delete(s.queues, cid)
	for i, id := range s.ring {
		if id == cid {
			s.ring = append(s.ring[:i], s.ring[i+1:]...)
			return
		}
	}
}
func (s *fairQueryScheduler) dispatchLocked() {
	for s.active < s.limit && len(s.ring) > 0 {
		cid := s.ring[0]
		s.ring = s.ring[1:]
		q := s.queues[cid]
		w := q[0]
		q = q[1:]
		if len(q) > 0 {
			s.queues[cid] = q
			s.ring = append(s.ring, cid)
		} else {
			delete(s.queues, cid)
		}
		s.active++
		w.granted = true
		close(w.ready)
	}
}
func (s *fairQueryScheduler) release() { s.mu.Lock(); s.active--; s.dispatchLocked(); s.mu.Unlock() }
func acquireQueryAttempt(cfg config, cid string, cancel <-chan struct{}) (func(), error) {
	if cfg.queryScheduler != nil {
		return cfg.queryScheduler.acquire(cid, cancel)
	}
	if cfg.querySem != nil {
		select {
		case cfg.querySem <- struct{}{}:
			return func() { <-cfg.querySem }, nil
		case <-cancel:
			return nil, context.Canceled
		}
	}
	select {
	case <-cancel:
		return nil, context.Canceled
	default:
		return func() {}, nil
	}
}
