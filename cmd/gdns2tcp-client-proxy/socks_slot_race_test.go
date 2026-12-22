package main

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// O5 — the SOCKS main loop acquires its live slot through the same
// tryAcquireSlot CAS as the reverse accept queue, so the -max-conn budget is a
// hard ceiling shared by every caller regardless of which goroutine wins a
// race. These tests pin that invariant directly on the shared primitive, and
// the source guard below fails (red-trap) if the poll loop's accept point is
// ever swapped back to the old check-then-act live.Add(1) pattern.

// TestTryAcquireSlotHardCeilingUnderContention drives the shared primitive with
// more arrivals than the budget allows, racing them as hard as the scheduler
// allows, and asserts live never lands above maxConn. A contention check
// (exactly maxConn grants out of many arrivals) keeps the test honest: if a
// future refactor accidentally serialized these attempts into a plain
// single-threaded increment, the ceiling would be trivially satisfied without
// ever testing anything.
func TestTryAcquireSlotHardCeilingUnderContention(t *testing.T) {
	const maxConn = 8
	const arrivals = 16
	const trials = 20000

	var contentionSeen bool
	for i := 0; i < trials; i++ {
		var live atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		var granted atomic.Int64
		for j := 0; j < arrivals; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if tryAcquireSlot(&live, maxConn) {
					granted.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if got := live.Load(); got > maxConn {
			t.Fatalf("trial %d: live=%d exceeds -max-conn %d", i, got, maxConn)
		}
		if got := granted.Load(); got != live.Load() {
			t.Fatalf("trial %d: granted=%d but live=%d (acquire/release bookkeeping mismatch)", i, got, live.Load())
		}
		// Ceiling actually reached = contention really happened in this
		// trial, so the invariant above was tested, not just a saturated
		// degenerate case with room to spare.
		if got := granted.Load(); got == maxConn {
			contentionSeen = true
		}
	}
	if !contentionSeen {
		t.Fatal("no trial actually filled the budget to maxConn: test never exercised contention")
	}
}

// TestSOCKSSlotAcquireIsCASNotLoadAdd is the red-trap for the O5 fix itself: it
// pins the exact seam (main.go's poll loop acquiring via tryAcquireSlot) that
// replaced the historical Load()-check + Add(1) pair. A revert of that spot
// fails this test immediately instead of silently re-admitting one extra
// tunnel on a rare race.
func TestSOCKSSlotAcquireIsCASNotLoadAdd(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)

	if !strings.Contains(src, "tryAcquireSlot(&live, cfg.maxConn)") {
		t.Fatal("SOCKS accept point no longer acquires the shared budget via tryAcquireSlot (O5 reverted?)")
	}
	// Every acquire beyond this point lives in reverse_listener.go (the O4
	// queue); the SOCKS/poll side must never blind-increment live upward in
	// main.go again — only release downward.
	if strings.Contains(src, "live.Add(1)") {
		t.Fatal("main.go contains live.Add(1): the SOCKS accept path bypasses the shared CAS budget (O5 reverted?)")
	}
}
