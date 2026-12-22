package main

import (
	"context"
	"testing"
	"time"
)

func TestFairSchedulerRotatesConnectionsNotWorkers(t *testing.T) {
	s := newFairQueryScheduler(1)
	release, err := s.acquire("bulk", nil)
	if err != nil {
		t.Fatal(err)
	}
	granted := make(chan string, 5)
	releases := make(chan func(), 5)
	for i := 0; i < 4; i++ {
		go func() {
			r, e := s.acquire("bulk", nil)
			if e == nil {
				granted <- "bulk"
				releases <- r
			}
		}()
	}
	waitQueued(t, s, 4)
	go func() {
		r, e := s.acquire("interactive", nil)
		if e == nil {
			granted <- "interactive"
			releases <- r
		}
	}()
	waitQueued(t, s, 5)
	release()
	first := <-granted
	(<-releases)()
	second := <-granted
	(<-releases)()
	if first != "interactive" && second != "interactive" {
		t.Fatalf("interactive connection starved behind workers: %s, %s", first, second)
	}
	for i := 0; i < 3; i++ {
		<-granted
		(<-releases)()
	}
}
func waitQueued(t *testing.T, s *fairQueryScheduler, n int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		count := 0
		for _, q := range s.queues {
			count += len(q)
		}
		s.mu.Unlock()
		if count == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("did not queue %d requests", n)
}
func TestFairSchedulerCancellationRemovesWaiter(t *testing.T) {
	s := newFairQueryScheduler(1)
	release, _ := s.acquire("busy", nil)
	cancel := make(chan struct{})
	result := make(chan error, 1)
	go func() { _, err := s.acquire("cancelled", cancel); result <- err }()
	waitQueued(t, s, 1)
	close(cancel)
	if err := <-result; err != context.Canceled {
		t.Fatalf("error=%v", err)
	}
	waitQueued(t, s, 0)
	release()
	r, err := s.acquire("next", nil)
	if err != nil {
		t.Fatal(err)
	}
	r()
}
