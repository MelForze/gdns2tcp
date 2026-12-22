package main

import "time"

// workerTuner is the per-tunnel AIMD controller for the active axchg worker
// fan-out (UPGRADE.md A2). Bulk throughput scales with in-flight rounds —
// workers × bytes-per-query ÷ (RTT + loss × RTO penalty) — but past the
// path's saturation point extra rounds just queue behind each other and a
// rate-limiting resolver starts dropping them. The tuner therefore:
//
//   - multiplies down on loss (errRate > 0.3 halves the fan-out),
//   - adds up on clean windows (+step after consecutive clean samples),
//   - freezes the ceiling when a raise stops increasing measured rounds/s
//     (saturation == the path's plateau, measured at ~730 rounds/s on our
//     reference rig at 64+ workers).
//
// Gates worker goroutines by index: workers with idx >= cur idle in the
// poll gate loop while the rest carry rounds. A manual -axchg-workers sets
// maximum == starting point and disables raising (an explicit operator
// choice wins); auto mode allows the tuner to grow toward maxWorkers.
type workerTuner struct {
	min, max, cur int32
	step          int32
	// grown marks a raise awaiting payoff confirmation; exactly one
	// plateau check runs growWindows after it.
	grown bool
	// growBaseRate is rounds/s measured in the window the raise happened;
	// a raise "pays" only if later windows beat it by more than 2%.
	growBaseRate float64
	growWindows  int
	// clean counts consecutive healthy windows before an increase.
	clean int
	// plateau, once detected, pins max to the level where the last raise
	// stopped paying. Zero means "not found yet".
	plateau int32
}

// growPayoffWindows is how many full windows a raise gets to lift measured
// rounds/s before it is declared a plateau.
const growPayoffWindows = 2

func newWorkerTuner(base int32) *workerTuner {
	if base < 2 {
		base = 2
	}
	min := base / 8
	if min < 2 {
		min = 2
	}
	step := base / 8
	if step < 1 {
		step = 1
	}
	return &workerTuner{min: min, max: base, cur: base, step: step}
}

// growCeiling allows the tuner to raise the fan-out beyond the tuning
// profile when -axchg-workers is unset (auto mode).
func (w *workerTuner) growCeiling(max int32) {
	if max > w.max {
		w.max = max
	}
	if w.plateau > 0 && w.plateau > w.max {
		w.plateau = 0 // ceiling opened again on a new path
	}
}

// observe folds one monitoring window into the tuner. succ/errs are the
// axchg round outcomes inside window; the zero-value window is ignored.
// Returns the active worker count to enforce.
func (w *workerTuner) observe(succ, errs int64, window time.Duration) int32 {
	total := succ + errs
	if total < 4 || window <= 0 {
		return w.cur
	}
	errRate := float64(errs) / float64(total)
	rate := float64(succ) / window.Seconds()

	switch {
	case errRate > 0.3:
		// Multiplicative decrease: a loss burst means the in-flight
		// crowding (or the path) is at fault — halve and relearn.
		w.cur = max(w.min, w.cur/2)
		w.clean = 0
		w.grown = false
	case errRate < 0.05:
		w.clean++
		// A raise gets growPayoffWindows to lift measured rounds/s. If it
		// didn't, the path is saturated here: freeze one level below the
		// raised value and settle on it.
		if w.grown {
			w.growWindows++
			if w.growWindows >= growPayoffWindows {
				if rate <= w.growBaseRate*1.02 {
					if w.plateau == 0 || w.cur < w.plateau {
						w.plateau = w.cur - w.step
						if w.plateau < w.min {
							w.plateau = w.min
						}
					}
					w.max = min(w.max, w.plateau)
					if w.cur > w.max {
						w.cur = w.max
					}
				}
				w.grown = false
			}
		}
		if w.clean >= 2 && !w.grown && w.cur < w.max {
			w.cur = min(w.max, w.cur+w.step)
			w.clean = 0
			w.grown = true
			w.growWindows = 0
			w.growBaseRate = rate
		}
	default:
		// Mild error blips: hold position, restart the clean counter.
		w.clean = 0
		w.grown = false
	}
	return w.cur
}
