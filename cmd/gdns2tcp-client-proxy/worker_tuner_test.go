package main

import "testing"

// A2: the tuner must raise the fan-out on clean windows when throughput
// keeps growing, and stop at the ceiling (manual -axchg-workers).
func TestWorkerTunerGrowsToCeiling(t *testing.T) {
	w := newWorkerTuner(32)
	w.growCeiling(64)
	const window = 1 // second: rate == succ
	// Scalable path: measured rounds/s scales with the active fan-out.
	for i := 0; i < 40 && w.cur < 64; i++ {
		w.observe(int64(w.cur)*10, 0, window)
	}
	if w.cur != 64 {
		t.Fatalf("cur=%d want 64 after clean growth", w.cur)
	}
	w.observe(640, 0, window)
	if w.cur != 64 {
		t.Fatalf("cur=%d exceeded ceiling 64", w.cur)
	}
}

// Manual ceiling (an explicit -axchg-workers): the tuner never raises.
func TestWorkerTunerManualCeilingFixed(t *testing.T) {
	w := newWorkerTuner(32) // growCeiling NOT called: operator pinned it
	for i := 0; i < 50; i++ {
		w.observe(int64(w.cur)*10, 0, 1)
	}
	if w.cur != 32 {
		t.Fatalf("cur=%d, manual ceiling must stay 32", w.cur)
	}
}

// A loss burst halves the fan-out (multiplicative decrease) and recovery
// re-climbs only from the reduced point.
func TestWorkerTunerHalvesOnLoss(t *testing.T) {
	w := newWorkerTuner(32)
	w.growCeiling(64)
	w.observe(320, 0, 1)
	w.observe(320, 0, 1)
	w.observe(320, 0, 1) // cur now raised once or twice
	start := w.cur
	w.observe(40, 400, 1) // errRate 0.9
	if got, want := w.cur, start/2; got != want {
		t.Fatalf("after loss burst cur=%d want half of %d = %d", got, start, want)
	}
	if w.cur < w.min {
		t.Fatalf("cur=%d below min %d", w.cur, w.min)
	}
}

// Saturation: a raise that does not lift measured rounds/s pins the ceiling
// one step below and the tuner settles there instead of climbing forever.
func TestWorkerTunerDetectsPlateau(t *testing.T) {
	w := newWorkerTuner(32)
	w.growCeiling(256)
	const window = 1
	// Constant throughput regardless of the fan-out: path saturation.
	for i := 0; i < 60; i++ {
		w.observe(320, 0, window)
	}
	if w.cur > 32+8 {
		t.Fatalf("cur=%d climbed past saturation without throughput gains", w.cur)
	}
	if w.plateau == 0 {
		t.Fatal("plateau was not detected on a saturated path")
	}
	if w.max > w.plateau {
		t.Fatalf("max=%d not frozen at plateau %d", w.max, w.plateau)
	}
}

// Tiny activity windows must not move the limit (no noise reactions).
func TestWorkerTunerIgnoresIdleWindows(t *testing.T) {
	w := newWorkerTuner(32)
	w.growCeiling(64)
	before := w.cur
	for i := 0; i < 10; i++ {
		w.observe(1, 0, 1) // total < 4
		w.observe(0, 1, 1)
	}
	if w.cur != before {
		t.Fatalf("cur moved on idle windows: %d -> %d", before, w.cur)
	}
}
