package main

import (
	"context"
	"errors"
	"sync"
	"time"
)

// proxyQueryTimeoutFloor bounds how short the adaptive per-attempt deadline
// may become on either transport. Below this, a healthy-but-busy forwarding
// resolver would be declared lost before it can answer.
//
// The floor trades a cheap error for an expensive one: a spurious retransmit
// costs one duplicate query (the server absorbs duplicates by request nonce),
// while an over-high floor costs a full stall at EVERY real loss. On a fast
// path (srtt ~20 ms) the old 500 ms floor dominated bulk transfer under loss:
// 5% loss averaged +25 ms per round against a ~20 ms RTT. 250 ms still sits
// an order of magnitude above fast-path srtt+4*variation. Live A/B (5% loss
// forwarder, 2026-11-28) measures the impact.
const proxyQueryTimeoutFloor = 250 * time.Millisecond

// queryRTTEstimator is shared by poll/control and axchg queries on both UDP
// and TCP transports. Generations prevent simultaneous failures of one old
// timeout from multiplying the backoff. The TCP transport needs the same
// estimator as UDP: a forwarding resolver that drops or stalls answers costs
// one full timeout per loss, so the fixed 5s default throttles bulk transfer
// to a crawl under a few percent loss.
type queryRTTEstimator struct {
	mu                       sync.Mutex
	srtt, variation, backoff time.Duration
	generation               uint64
}

func (r *txtResolver) queryTimeout(maximum time.Duration) (time.Duration, uint64) {
	if maximum <= 0 {
		maximum = 5 * time.Second
	}
	r.rtt.mu.Lock()
	defer r.rtt.mu.Unlock()
	if r.rtt.srtt == 0 {
		return maximum, r.rtt.generation
	}
	return min(maximum, max(proxyQueryTimeoutFloor, r.rtt.srtt+4*r.rtt.variation, r.rtt.backoff)), r.rtt.generation
}

func (r *txtResolver) recordQuerySuccess(elapsed time.Duration) {
	if elapsed <= 0 {
		return
	}
	r.rtt.mu.Lock()
	defer r.rtt.mu.Unlock()
	if r.rtt.srtt == 0 {
		r.rtt.srtt = elapsed
		r.rtt.variation = elapsed / 2
	} else {
		delta := elapsed - r.rtt.srtt
		if delta < 0 {
			delta = -delta
		}
		r.rtt.variation += (delta - r.rtt.variation) / 4
		r.rtt.srtt += (elapsed - r.rtt.srtt) / 8
	}
	r.rtt.backoff = 0
	r.rtt.generation++
}

// snapshot returns the current (srtt, variation) estimates for the metrics
// endpoint (A3). Hot-path readers under lock for a consistent pair.
func (e *queryRTTEstimator) snapshot() (time.Duration, time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.srtt, e.variation
}

func (r *txtResolver) recordQueryTimeout(used time.Duration, generation uint64, err error) {
	r.metrics.queryTimeout()
	if used <= 0 || err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	// Only genuine exchange losses train the backoff: socket deadlines and
	// the pools' own "<udp|tcp> exchange timeout" results.
	if !isExchangeDeadline(err) {
		return
	}
	r.rtt.mu.Lock()
	defer r.rtt.mu.Unlock()
	if r.rtt.srtt == 0 || generation != r.rtt.generation {
		return
	}
	maximum := r.timeout
	if maximum <= 0 {
		maximum = 5 * time.Second
	}
	if used >= maximum/2 {
		r.rtt.backoff = maximum
	} else {
		// Grow at least used+3*floor: after an isolated loss the retry runs
		// at the low floor, but if that retry ALSO loses, the next deadline
		// must already clear a slow-down step (the classic "route got 40x
		// slower" case) in one hop — exactly what the old 500ms floor
		// produced (2*500 = 1000ms). Consecutive-loss growth above
		// used >= 3*floor stays the plain doubling it has always been.
		r.rtt.backoff = 2 * used
		if atLeast := used + 3*proxyQueryTimeoutFloor; r.rtt.backoff < atLeast {
			r.rtt.backoff = atLeast
		}
	}
	r.rtt.generation++
}

// hedgeMinDelay is the shortest wait before firing the duplicate query.
// Well above a healthy fast path's srtt (so hedging stays dormant on clean
// lines) and far below the RTO floor (so it triggers long before a stalled
// first copy would burn a full lost-packet timeout).
const hedgeMinDelay = 120 * time.Millisecond

// hedgeRescueMinTimeout is the smallest budget a LATE hedge still spends on
// the wire. BUG-7 fix: a hedge that fired with almost no deadline window left
// used to give up WITHOUT sending anything ("dead rescue"), yet still counted
// hedge_fired AND a query_timeouts/RTO penalty — the worst of both worlds: a
// full deadline burned and zero wire rescue. Dispatching the duplicate with a
// small-but-genuine budget gives the round a real chance to be rescued (a live
// answer within tens of milliseconds is common) at the cost of at most ~40 ms
// of overshoot past the primary's deadline.
const hedgeRescueMinTimeout = 40 * time.Millisecond

type queryOutcome struct {
	response []byte
	segments []string
	err      error
	// shortRescue marks the minimal-budget late rescue (BUG-7): its failure
	// costs a few ms of wire time, not a full query-budget burn, so it must
	// not price the RTO estimator or query_timeouts by itself.
	shortRescue bool
}

// queryResponseTimeoutCancel sends ONE query and — if no validated answer
// lands within the hedge delay — a duplicate of the same name to the hedge
// target (-ds2, or the same server when none is configured). The query is
// idempotent (the server absorbs duplicates by request nonce), so the race
// is safe; the first VALIDATED answer wins and a late duplicate is dropped
// by its own transaction-ID waiter at the pool. Only one RTT sample trains
// the estimator — the winner's — keeping the per-query accounting identical
// to the unhedged path.
//
// Validate DNS/TXT before using a successful RTT sample. TC, malformed replies,
// DNS errors and cancellation do not train the estimator. The caller's shorter
// timeout/deadline remains an upper bound, without changing resolver.timeout.
func (r *txtResolver) queryResponseTimeoutCancel(name string, extra [][]byte, maximum time.Duration, cancel <-chan struct{}) ([]byte, []string, error) {
	used, generation := r.queryTimeout(maximum)
	started := time.Now()

	// Hedge delay: fire the duplicate BEFORE the primary attempt's deadline
	// so a stalled or lost first copy cannot burn a whole RTO (the dominant
	// loss cost). Above the floor grows with the estimated RTT so slow honest
	// paths (srtt 200 ms) do not hedge against their own latency.
	hedgeDelay := hedgeMinDelay
	r.rtt.mu.Lock()
	if r.rtt.srtt > 0 {
		if d := r.rtt.srtt + 2*r.rtt.variation; d > hedgeDelay {
			hedgeDelay = d
		}
	}
	r.rtt.mu.Unlock()
	if hedgeDelay >= used {
		return r.queryUnhedged(name, extra, used, generation, started, cancel)
	}

	results := make(chan queryOutcome, 2)
	var attemptWG sync.WaitGroup
	attempt := func(hedge bool, timeout time.Duration, shortRescue bool) {
		defer attemptWG.Done()
		if hedge {
			// Count only duplicates that actually reach the wire.
			r.metrics.hedgeFired()
		}
		var resp []byte
		var id uint16
		var err error
		if hedge {
			resp, id, err = r.exchangeNameHedgeTimeoutCancel(name, extra, timeout, cancel)
		} else {
			resp, id, err = r.exchangeNameTimeoutCancel(name, extra, timeout, cancel)
		}
		if err != nil {
			results <- queryOutcome{err: err, shortRescue: shortRescue}
			return
		}
		segments, perr := parseTXTSegments(resp, id, name)
		if perr != nil {
			results <- queryOutcome{err: perr, shortRescue: shortRescue}
			return
		}
		results <- queryOutcome{response: resp, segments: segments, shortRescue: shortRescue}
	}
	attemptWG.Add(1)
	go attempt(false, used, false)

	var hedgeTimer <-chan time.Time
	if hedgeDelay > 0 {
		t := time.NewTimer(hedgeDelay)
		defer t.Stop()
		hedgeTimer = t.C
	}

	// fireHedge dispatches the duplicate. BUG-7 fix: the residual budget is
	// measured HERE at dispatch time (a freshly scheduled goroutine can run
	// arbitrarily late and mis-measure it), and a hedge landing in the last
	// hedgeRescueMinTimeout of the window still goes ON THE WIRE with that
	// minimal budget instead of aborting without sending. The old dead-rescue
	// branch burned a full deadline plus a phantom hedge_fired/query_timeouts
	// pair with zero wire benefit.
	hedgeFired := false
	hedgeShort := false // the round carries a minimal-budget rescue
	outstanding := 1    // dispatched attempts that have not reported yet
	fireHedge := func() {
		hedgeFired = true
		hedgeTimer = nil
		budget := used - time.Since(started)
		shortRescue := budget < hedgeRescueMinTimeout
		if shortRescue {
			// BUG-7 fix: never abort without sending — clamp to a small
			// nonzero budget so the rescue gets a genuine minimal chance.
			budget = hedgeRescueMinTimeout
			hedgeShort = true
		}
		outstanding++
		attemptWG.Add(1)
		go attempt(true, budget, shortRescue)
	}
	var fullErr, rescueErr error
	for {
		select {
		case <-cancel:
			// Walk the in-flight attempts out of the pools BEFORE returning:
			// their transaction-id waiters (and scheduler slots upstream)
			// must not still be held when callers observe cancellation.
			attemptWG.Wait()
			return nil, nil, context.Canceled
		case <-hedgeTimer:
			hedgeTimer = nil
			if !hedgeFired {
				fireHedge()
			}
		case o := <-results:
			outstanding--
			if o.err == nil {
				r.recordQuerySuccess(time.Since(started))
				return o.response, o.segments, nil
			}
			if errors.Is(o.err, context.Canceled) {
				attemptWG.Wait()
				return nil, nil, o.err
			}
			// BUG-7 fix: prefer a full-budget failure as the recorded loss.
			// A minimal-budget rescue that misses in ~40 ms is not a full
			// query-budget burn and must not price the RTO by itself.
			if o.shortRescue {
				if rescueErr == nil {
					rescueErr = o.err
				}
			} else if fullErr == nil {
				fullErr = o.err
			}
			if !hedgeFired {
				// A failed attempt triggers the duplicate immediately: the
				// hedge target may still answer while the primary path is
				// broken (dead resolver, refused upstream, ...).
				fireHedge()
				continue
			}
			if hedgeShort && outstanding > 0 {
				// BUG-7 fix: with a minimal-budget rescue in flight (or just
				// spent) the round must observe BOTH outcomes before pricing
				// the loss, so exactly ONE recordQueryTimeout follows the one
				// real full-budget burn — instead of the old phantom
				// hedge_fired + query_timeouts pair for a query that was
				// never even sent.
				continue
			}
			err := fullErr
			if err == nil {
				err = rescueErr
			}
			r.recordQueryTimeout(used, generation, err)
			return nil, nil, err
		}
	}
}

// queryUnhedged is the pre-hedge fast path, preserved verbatim for budgets
// where no room exists for a duplicate (used <= hedgeDelay).
func (r *txtResolver) queryUnhedged(name string, extra [][]byte, used time.Duration, generation uint64, started time.Time, cancel <-chan struct{}) ([]byte, []string, error) {
	response, id, err := r.exchangeNameTimeoutCancel(name, extra, used, cancel)
	if err != nil {
		r.recordQueryTimeout(used, generation, err)
		return nil, nil, err
	}
	segments, err := parseTXTSegments(response, id, name)
	if err != nil {
		return nil, nil, err
	}
	r.recordQuerySuccess(time.Since(started))
	return response, segments, nil
}
