package main

import (
	"testing"
	"time"
)

// BUG-7 regression: a jammed write run refused with "ERR seq" while the
// server's SYNC hint creeps forward on OTHER workers' drain (this run's
// cursor stands still: moved == 0) must NOT see its stall ladder reset. The
// applied-creep reset that used to live in the worker's refusal block kept
// restarting the ladder, so the run re-sent already-answered chunks at
// wire-RTT rate forever (+34% excess queries / 14,868 answered-chunk
// re-sends on a 2MB bulk GET). Pacing must key on THIS run's progress only,
// and a zero-progress re-send is floored at errSeqMinResendWait.
func TestErrSeqResyncPaceNoResetOnGlobalSyncCreep(t *testing.T) {
	job := &awriteJob{seqs: []uint64{0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b}}
	stalls := 0
	var lastWait time.Duration
	for i := 0; i < 12; i++ {
		// Globally-creeping server SYNC: rising every refusal, but still
		// below this run's first un-acked chunk — exactly the signature
		// captured live (ladder 0/0/0 -> 5/10/20/... -> reset -> repeat).
		sre := &seqResyncError{applied: uint64(0x30 + i)}
		moved, newStalls, wait := errSeqResyncPace(job, sre.applied, stalls)
		if moved != 0 {
			t.Fatalf("refusal %d: moved=%d, want 0 (applied %x is below seq %x)", i, moved, sre.applied, job.seqs[0])
		}
		if newStalls != stalls+1 {
			t.Fatalf("refusal %d: stalls %d -> %d despite applied creep to %x — BUG-7 ladder reset is back",
				i, stalls, newStalls, sre.applied)
		}
		stalls = newStalls
		if wait < errSeqMinResendWait {
			t.Fatalf("refusal %d (stalls=%d): zero-progress wait %v, want >= %v — wire-RTT resend is back",
				i, stalls, wait, errSeqMinResendWait)
		}
		lastWait = wait
	}
	if job.cursor != 0 {
		t.Fatalf("cursor moved to %d with applied below the run — resync broke", job.cursor)
	}
	// After N refusals the ladder is still growing, not resetting: the 8th
	// refusal sits at backpressureRetryDelay(5) whose band is [80ms, 160ms].
	if stalls != 12 {
		t.Fatalf("stalls=%d after 12 refused rounds, want 12", stalls)
	}
	if lastWait < 80*time.Millisecond {
		t.Fatalf("late-ladder wait %v, want >= 80ms — pacing must escalate past the floor", lastWait)
	}

	// Bounded resend count over a simulated 1s window: with the 25ms floor
	// (and the growing backoff behind it) a standing refusal can re-send at
	// most 40 times per second per jammed chunk — not wire-RTT rate (the
	// pre-fix storm was hundreds of rounds per second).
	probe := &awriteJob{seqs: []uint64{0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b}}
	resends := 0
	budget := time.Duration(0)
	stalls = 0
	for budget < time.Second {
		var wait time.Duration
		_, stalls, wait = errSeqResyncPace(probe, 0x30, stalls) // SYNC creeps below the run: moved == 0
		budget += wait
		resends++
		if resends > 1000 {
			t.Fatal("simulated window never filled — wait not accumulating")
		}
	}
	if resends > 40 {
		t.Fatalf("%d re-sends in a simulated 1s window (%.0f/s), want <= 40 — zero-progress pacing rides the wire RTT again", resends, float64(resends))
	}
}

// BUG-7: real progress keeps its fast path — a resync that advanced THIS
// run's cursor resets the ladder and re-sends the confirmed remainder at
// once (the healthy bulk path under lost ACKs).
func TestErrSeqResyncPaceProgressResetsLadder(t *testing.T) {
	job := &awriteJob{seqs: []uint64{0x30, 0x31, 0x32, 0x33, 0x34}}
	moved, stalls, wait := errSeqResyncPace(job, 0x32, 42)
	if moved != 3 || job.cursor != 3 {
		t.Fatalf("moved=%d cursor=%d, want 3/3 — SYNC resync stopped advancing", moved, job.cursor)
	}
	if stalls != 1 {
		t.Fatalf("stalls=%d after real progress, want 1 (ladder reset)", stalls)
	}
	if wait != 0 {
		t.Fatalf("wait=%v after real progress, want 0 — confirmed remainder must re-send at once", wait)
	}
	// A job fully acknowledged by the resync finishes as a clean write (the
	// worker breaks out of the refusal loop) — the tail is never dropped.
	_, _, _ = errSeqResyncPace(job, 0x34, stalls)
	if !job.done() {
		t.Fatal("resync did not finish the job — un-sent tail would become a sequence hole")
	}
}

// BUG-7 root overdraw fix: the reader cuts a new awrite job only while the
// resident un-acked write-seq span (live jobs, cut but not yet fully
// acked/abandoned) plus the largest possible cut fits the server's awrite
// window. Held multi-chunk jobs kept 768-2048 seqs resident against
// awriteWindowSeqs=512 and drew "ERR seq" for every stream sharing the
// window. The gate bites at NEW cuts only — a worker holding a mid-job run
// is never parked (7e35321: holders must not be parked).
func TestCanCutWriteRunGatesNewCutsOnResidentWindow(t *testing.T) {
	if awriteBatchCut > awriteWindowSeqs {
		t.Fatalf("awriteBatchCut=%d exceeds awriteWindowSeqs=%d", awriteBatchCut, awriteWindowSeqs)
	}
	// BUG-7 second root: the cut size is DYNAMIC (awriteBatchCut only while
	// the extra uplink is ACTIVE, else 1 — writeCutBatch), and the gate must
	// use the EFFECTIVE batch so "resident + next cut" stays inside the
	// window either shape. Bisect evidence: 932a540's unconditional 8-chunk
	// jobs cost +27% wall in classic presentation (identical wire traffic).
	allowedMax := int64(awriteWindowSeqs - awriteBatchCut) // last resident span that still fits with batching
	for _, tc := range []struct {
		pending int64
		batch   int
		want    bool
	}{
		{0, awriteBatchCut, true},
		{allowedMax - 1, awriteBatchCut, true},
		{allowedMax, awriteBatchCut, true},
		{allowedMax + 1, awriteBatchCut, false}, // one seq past the fit -> refuse
		{awriteWindowSeqs - 1, awriteBatchCut, false},
		{awriteWindowSeqs, awriteBatchCut, false}, // >= awriteWindow: never cut
		{768, awriteBatchCut, false},              // the live overdraw signature
		{2048, awriteBatchCut, false},             // ...and its worst observed form
		// Single-chunk cuts (classic presentation): the same 511-seq
		// resident span that must NOT cut a batch of 8 fits a batch of 1.
		{0, 1, true},
		{awriteWindowSeqs - 1, 1, true},
		{awriteWindowSeqs, 1, false},
	} {
		if got := canCutWriteRun(tc.pending, tc.batch); got != tc.want {
			t.Fatalf("canCutWriteRun(%d, batch=%d) = %v, want %v", tc.pending, tc.batch, got, tc.want)
		}
	}

	// Wiring pin: the reader gate is fed writeCutBatch() — a non-active
	// tunnel accepts pending=511, an active one gates it.
	ts := &tunnelSession{} // zero state = probing (not active)
	if ts.writeCutBatch() != 1 {
		t.Fatalf("writeCutBatch()=%d while probing, want 1 — classic runs must be single-chunk", ts.writeCutBatch())
	}
	if !canCutWriteRun(awriteWindowSeqs-1, ts.writeCutBatch()) {
		t.Fatal("canCutWriteRun(511, batch=1) = false, want true — single-chunk cut still fits the window")
	}
	ts.extraUplinkState.Store(extraUplinkActive)
	if got := ts.writeCutBatch(); got != awriteBatchCut {
		t.Fatalf("writeCutBatch()=%d while active, want awriteBatchCut=%d", got, awriteBatchCut)
	}
	if canCutWriteRun(awriteWindowSeqs-1, ts.writeCutBatch()) {
		t.Fatal("canCutWriteRun(511, batch=8) = true, want false — batched cut must be gated past the window")
	}
}

// BUG-7 second root: writeCutBatch follows the extraUplinkState machine
// exactly — the C1 multiplier (awriteBatchCut=8) applies ONLY while the
// ADDITIONAL bundle presentation is ACTIVE (a multi-chunk run rides one DNS
// round-trip). Probing and off are classic per-chunk drains, so the reader
// must cut 1-chunk jobs there: 932a540's unconditional 8-chunk jobs cost
// +27% wall in classic presentation (live A/B on a 5%-loss route) while the
// kill-switch showed the cost was never the ADDITIONAL presentation itself.
func TestWriteCutBatchFollowsExtraUplinkState(t *testing.T) {
	if awriteBatchCut != 8 {
		t.Fatalf("awriteBatchCut=%d, want 8 — the C1 uplink multiplier moved", awriteBatchCut)
	}
	for _, tc := range []struct {
		state int32
		want  int
	}{
		{extraUplinkProbing, 1}, // probing presents bundles but must not batch cuts
		{extraUplinkOff, 1},     // silent downgrade / old peer: classic drains
		{extraUplinkActive, awriteBatchCut},
	} {
		ts := &tunnelSession{}
		ts.extraUplinkState.Store(tc.state)
		if got := ts.writeCutBatch(); got != tc.want {
			t.Fatalf("writeCutBatch(state=%s) = %d, want %d", ts.extraUplinkModeLabel(), got, tc.want)
		}
	}
}
