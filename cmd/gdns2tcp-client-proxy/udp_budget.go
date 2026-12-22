package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

func (r *txtResolver) budget() int {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if r.responseBudget == 0 {
		r.responseBudget = gproxy.MaxResponseBudget
	}
	return r.responseBudget
}
func (r *txtResolver) shrinkBudget(used int) int {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if r.responseBudget == 0 {
		r.responseBudget = gproxy.MaxResponseBudget
	}
	if used <= r.responseBudget {
		r.responseBudget = max(gproxy.MinResponseBudget, used/2)
	}
	r.budgetSuccesses = 0
	return r.responseBudget
}
func (r *txtResolver) budgetSuccess(used int) {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if used != r.responseBudget {
		return
	}
	r.budgetSuccesses++
	if r.budgetSuccesses >= 32 {
		r.responseBudget = min(gproxy.MaxResponseBudget, r.responseBudget+128)
		r.budgetSuccesses = 0
	}
}

// BUG-5: corrupted fragment detection at fetch time, not only at final AEAD
// verification. The optional verify hook (variadic so existing callers keep
// compiling) runs the DATA-payload verification chain — base64 → AEAD open →
// decompress — over a fully assembled multi-fragment window BEFORE the window
// is handed to the caller, so corruption is discovered while the fetch state
// (seq/total/ack, accumulated bytes) is still at hand and a corrupted
// sub-range can be re-fetched and replaced in place instead of discarding all
// progress and restarting from offset 0.
func exchangeWithBudget(cfg config, r *txtResolver, cid string, args []string, extra [][]byte, shard string, cancel <-chan struct{}, verify ...func(seq, payload string) error) ([]string, error) {
	adaptive := !cfg.tcp && cfg.protocolMode != nil && cfg.protocolMode.Load() >= agentProtocolV3
	retries := max(1, cfg.retries)
	budget := 0
	if adaptive {
		budget = gproxy.MaxResponseBudget
	}
	offset, total := 0, 0
	seq := ""
	ack := ""
	partFails := 0
	corruptFails := 0
	// The assembled window is mutable bytes (not a strings.Builder): on
	// verification failure a targeted sub-range is truncated and re-fetched.
	payload := make([]byte, 0, 8192)
	// spans records the start offset of every accepted fragment so the
	// repair ladder can address "the last N fragments" as re-fetch targets.
	spans := make([]int, 0, 64)
	var verifyPayload func(seq, payload string) error
	if len(verify) > 0 {
		verifyPayload = verify[0]
	}
	var repairPlan []int
	planned := false
	// The largest retained UDP chunk is < 8 KiB base64. Even at the floor
	// fragments must suffice for that whole window; the cap is raised well
	// above the historical 64 since a corrupted/shrunken response budget
	// legitimately needs many small fragments to finish one window, and a
	// premature loop exit there aborts a fetch that was making steady
	// forward progress (BUGS.md, BUG-5). Still finite, so a malformed peer
	// can never loop us forever.
	for fragment := 0; fragment < 256; fragment++ {
		var segs []string
		var err error
		failures := 0
		reductions := 0
		for {
			release, acquireErr := acquireQueryAttempt(cfg, cid, cancel)
			if acquireErr != nil {
				return nil, acquireErr
			}
			queryArgs := args
			if adaptive {
				// A different cid may learn a smaller ceiling while this
				// worker waits for its slot. Refresh after admission, without
				// growing the budget of an exchange already being fragmented.
				budget = min(budget, r.budget())
				queryArgs = append([]string(nil), args[:len(args)-3]...)
				marker := fmt.Sprintf("r-%x-%x", budget, offset)
				if offset > 0 {
					queryArgs = append([]string(nil), args[:2]...)
					marker += "-" + seq
				}
				queryArgs = append(queryArgs, marker)
				queryArgs = append(queryArgs, args[len(args)-3:]...)
			}
			name := protocol.JoinNameFast(cfg.retryShardAuthDomain(shard, failures), "axchg", queryArgs)
			segs, err = r.queryStringsNoRetryCancel(name, extra, cancel)
			release()
			if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" {
				head := ""
				if len(segs) > 0 {
					head = segs[0]
				}
				fmt.Fprintf(os.Stderr, "q adaptive=%v frag=%d off=%d wseq=%s extra=%d head=%q err=%v\n", adaptive, fragment, offset, args[1], len(extra), head, err)
			}
			if err == nil {
				break
			}
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			failures++
			sizeFailure := errors.Is(err, errDNSResponseTruncated) || isTimeout(err) || strings.Contains(err.Error(), "exchange timeout")
			if adaptive && sizeFailure && budget > gproxy.MinResponseBudget && (errors.Is(err, errDNSResponseTruncated) || failures >= 2) && reductions < 6 {
				budget = r.shrinkBudget(budget)
				reductions++
			} else if failures >= retries {
				return nil, err
			}
			timer := time.NewTimer(time.Duration(min(failures, 3)) * retryBackoff)
			select {
			case <-cancel:
				timer.Stop()
				return nil, context.Canceled
			case <-timer.C:
			}
		}
		if len(segs) > 0 && isTerminalReadHead(segs) && offset > 0 {
			// BUG-5 follow-up (2026-12-20, live trap TestSOCKSStreamThroughCappedU
			// DPWithoutTCP): the server hands the OLDEST UN-ACKED read seq to
			// every concurrent poller; once ONE of them completes it and the
			// readAck the winner reports advances past this seq, the server
			// drops retention and answers every further fetch for it with a
			// CLEAN "EMPTY" ("CLOSED" likewise). That is provably a DEAD
			// sequence — the bytes are gone forever — and no amount of sticky
			// re-requests can revive it; riding the corrupt-fail budget here
			// burned up to retries*16 scheduler slots per loser and stalled
			// the whole tunnel behind them. A CLEAN terminal answer is
			// therefore an immediate abort (the caller retries a fresh
			// exchange, which picks the CURRENT oldest un-acked seq and goes
			// productive). Raw link corruption is different by nature — it
			// never produces clean heads — and keeps the sticky handling.
			return nil, errors.New("read sequence retired mid-assembly (EMPTY/CLOSED)")
		}
		if !adaptive || len(segs) < 2 || !strings.HasPrefix(segs[1], "PART ") {
			// Two very different situations share this branch. Fresh fetch
			// (offset still 0): nothing was accumulated, this is the whole
			// answer and can be returned as-is. Mid-assembly (offset > 0):
			// whatever arrived is NOT a valid PART continuation — most likely
			// link corruption that survived DNS framing (observed `EMPT\x03`)
			// — and must NOT reset the fetch. Bail-and-retry both would
			// discard the accumulated fragment bytes and restart at offset 0,
			// which the 2026-12-06 A/B measured as the BUG-5 retry storm:
			// hundreds of identical fetch loops, none smart enough to keep
			// the progress they already had. The server retains the same
			// ciphertext under the same seq, so the correct action is to
			// re-request THIS SAME offset and continue assembling in place.
			if offset > 0 {
				// THIS retry authority is deliberately separate from
				// `partFails` above: that one is the budget for genuine
				// PART-bound/length/consistency validation failures and is
				// capped tight at cfg.retries (small, e.g. 5) since those
				// aim to escalate real errors fast. A non-PART head under
				// an in-progress multi-part fetch is different by nature:
				// under a hostile/corrupting relay it is EXPECTED to recur
				// many times for the same byte window, and progress is now
				// sticky (offset never rolls back). Using the tight budget
				// here aborted the fetch after only ~6 corruption events
				// even though the numbers were still advancing fine —
				// measured live (BUGS.md, retry-5..8) as frequent wedge
				// despite a healthy per-attempt offset progression. This
				// generous cap is still hard (protects against an infinite
				// loop under permanent corruption that never yields a
				// clean answer) but high enough to outlast realistic
				// bursty corruption while sticky progress keeps accumulating.
				corruptFails++
				if corruptFails > retries*16 {
					return nil, errors.New("unexpected response head during multi-part fetch")
				}
				timer := time.NewTimer(time.Duration(min(corruptFails, 3)) * retryBackoff)
				select {
				case <-cancel:
					timer.Stop()
					return nil, context.Canceled
				case <-timer.C:
				}
				continue
			}
			return segs, nil
		}
		partErr := ""
		contentCorrupt := false
		fields := strings.Fields(segs[1])
		if len(fields) != 4 {
			partErr = "malformed PART response"
		} else {
			gotOffset, e1 := strconv.ParseUint(fields[2], 16, 16)
			gotTotal, e2 := strconv.ParseUint(fields[3], 16, 16)
			switch {
			case e1 != nil || e2 != nil || int(gotOffset) != offset || gotTotal == 0 || gotTotal > 8192:
				partErr = "invalid PART bounds"
			case offset == 0:
				seq = fields[1]
				total = int(gotTotal)
				ack = segs[0]
			case fields[1] != seq || int(gotTotal) != total || segs[0] != ack:
				partErr = "PART changed retained sequence"
			}
			if partErr == "" {
				part := strings.Join(segs[2:], "")
				if len(part) == 0 || len(part) > budget || offset+len(part) > total {
					partErr = "invalid PART length"
				} else if fragmentContentCorrupt(offset, total, part) {
					// Incremental CONTENT check: the fragment's bytes cannot
					// belong to the window's base64 blob (raw link garbage
					// such as `EMPT\x03` smeared inside the part text passes
					// every framing check above). Reject just this fragment;
					// the offset stays put so the very same range is
					// re-requested next iteration.
					partErr = "corrupt PART content"
					contentCorrupt = true
				} else {
					payload = append(payload, part...)
					spans = append(spans, offset)
					offset += len(part)
					// BUG-5: steady forward progress forgives past failures —
					// these budgets limit CONSECUTIVE runs of failures without
					// progress, not lifetime totals. Without the reset a long
					// fetch under chronic corruption was killed by cumulative
					// failures even though every offset kept advancing.
					partFails, corruptFails = 0, 0
				}
			}
		}
		if partErr != "" {
			// A garbled PART response (link corruption, not an absent peer)
			// must never throw away the window already assembled: the server
			// retains the same ciphertext under the same seq, so the next
			// query re-requests this SAME offset and the payload simply
			// resumes (BUG-5 retry storms). BUG-5 doctrine: chronic link corruption — including base64-baked
			// garbage rejected by the incremental content check — is EXPECTED
			// to recur and rides the generous corruptFails budget (retries*16,
			// reset by every accepted fragment), while genuine framing/
			// consistency validation failures escalate on the tight partFails
			// budget (cfg.retries). Both stay hard-bounded: a peer sending
			// infinite garbage can never loop us forever.
			fails, limit := partFails+1, retries
			if contentCorrupt {
				fails, limit = corruptFails+1, retries*16
				if fails > limit {
					return nil, errors.New("unexpected response head during multi-part fetch")
				}
				corruptFails = fails
			} else {
				if fails > limit {
					return nil, errors.New(partErr)
				}
				partFails = fails
			}
			timer := time.NewTimer(time.Duration(min(fails, 3)) * retryBackoff)
			select {
			case <-cancel:
				timer.Stop()
				return nil, context.Canceled
			case <-timer.C:
			}
			continue
		}
		if offset == total {
			// BUG-5: the final AEAD tier. The per-fragment content check
			// cannot verify the AEAD — the tag authenticates the whole
			// ciphertext in one piece, no prefix opens — so the completed
			// window gets the exact verification the caller would run after
			// the exchange, right here while the fetch state is still live.
			// Wire corruption can bake base64-legal bytes into the middle of
			// a fragment and only this tier sees it. On failure the buffer is
			// suspect: re-fetch ONLY a targeted sub-range (last fragment /
			// last 3 / last 8 / second half, escalating) and replace those
			// bytes in place — never restart the whole fetch at offset 0 on
			// the first failed verification.
			if verifyPayload == nil || verifyPayload(seq, string(payload)) == nil {
				r.budgetSuccess(budget)
				return []string{ack, "DATA " + seq, string(payload)}, nil
			}
			if !planned {
				repairPlan = repairFetchTargets(spans, total)
				planned = true
			}
			if len(repairPlan) == 0 {
				return nil, errors.New("axchg payload verification failed")
			}
			target := repairPlan[0]
			repairPlan = repairPlan[1:]
			payload = payload[:target]
			for len(spans) > 0 && spans[len(spans)-1] >= target {
				spans = spans[:len(spans)-1]
			}
			offset = target
			continue
		}
	}
	return nil, errors.New("axchg fragment limit exceeded")
}

// isTerminalReadHead reports whether an axchg response carries a clean,
// terminal read head ("EMPTY" / "CLOSED"): the read side has nothing for this
// sequence — either nothing at all right now, or, when seen mid-assembly,
// provably never again for the pinned sequence (see the BUG-5 follow-up note
// in exchangeWithBudget).
func isTerminalReadHead(segs []string) bool {
	if len(segs) == 1 {
		return segs[0] == "EMPTY" || segs[0] == "CLOSED"
	}
	return len(segs) >= 2 && (segs[1] == "EMPTY" || segs[1] == "CLOSED")
}

// fragmentContentCorrupt reports whether a PART fragment's bytes cannot be a
// region of the window's standard-base64 blob. BUG-5: corrupted fragment
// detection at fetch time, not only at final AEAD verification — raw link
// garbage (control bytes, label junk like `EMPT\x03`) reaches TXT payloads
// while still passing every framing check, and accepting it poisoned the
// whole assembled window so the late AEAD check restarted the fetch at 0.
// Padding '=' is legal only as the last 1..2 bytes of the complete blob.
func fragmentContentCorrupt(offset, total int, part string) bool {
	for i := 0; i < len(part); i++ {
		c := part[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
		case c == '=':
			if offset+len(part) != total || offset+i < total-2 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// repairFetchTargets builds the escalation ladder of re-fetch start offsets
// for a window whose final verification failed: the last fragment, the last
// 3, the last 8 fragments ("last N fragments"), then the second half of the
// window (bisection), each strictly widening the re-fetched suffix so a
// corrupted segment is isolated and replaced by fresh bytes; the whole window
// (offset 0) is the final, in-place rung before giving up. BUG-5: never
// restart at 0 as the FIRST reaction to a failed verification.
func repairFetchTargets(spans []int, total int) []int {
	seen := make(map[int]bool)
	cands := make([]int, 0, 4)
	add := func(t int) {
		if t > 0 && t < total && !seen[t] {
			seen[t] = true
			cands = append(cands, t)
		}
	}
	n := len(spans)
	for _, k := range []int{1, 3, 8} {
		if n-k >= 0 {
			add(spans[n-k])
		}
	}
	add(total / 2)
	sort.Sort(sort.Reverse(sort.IntSlice(cands)))
	return append(cands, 0)
}
