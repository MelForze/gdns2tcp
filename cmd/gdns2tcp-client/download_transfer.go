package main

import (
	"context"
	"errors"
	"fmt"
	"gdns2tcp/internal/protocol"
	"math/bits"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var errDownloadNoProgress = errors.New("download stopped: no verified payload progress")

type downloadProgress struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	mu      sync.Mutex
	last    time.Time
	done    chan struct{}
	control *downloadControl
	timeout time.Duration
}

func newDownloadProgress(r *txtResolver, control *downloadControl, timeout time.Duration) *downloadProgress {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	p := &downloadProgress{ctx: ctx, cancel: cancel, last: time.Now(), done: make(chan struct{}), control: control, timeout: timeout}
	go func() {
		defer close(p.done)
		ticker := time.NewTicker(max(time.Millisecond, min(time.Second, timeout/4)))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.mu.Lock()
				stalled := time.Since(p.last) >= timeout
				p.mu.Unlock()
				if stalled {
					cancel(errDownloadNoProgress)
					p.mu.Lock()
					c := p.control
					p.mu.Unlock()
					if c != nil {
						c.limiter.stop()
					}
					r.close() // interrupt pooled socket reads; native LookupTXT uses ctx below
					return
				}
			}
		}
	}()
	return p
}

func (p *downloadProgress) mark() { p.mu.Lock(); p.last = time.Now(); p.mu.Unlock() }
func (p *downloadProgress) stop() { p.cancel(nil); <-p.done }

func (p *downloadProgress) failure(err error) error {
	if cause := context.Cause(p.ctx); cause != nil {
		return cause
	}
	p.mu.Lock()
	expired := time.Since(p.last) >= p.timeout
	p.mu.Unlock()
	if expired {
		return fmt.Errorf("%w: %v", errDownloadNoProgress, err)
	}
	return err
}

func (p *downloadProgress) queryContext() (context.Context, context.CancelFunc) {
	p.mu.Lock()
	deadline := p.last.Add(p.timeout)
	p.mu.Unlock()
	return context.WithDeadline(p.ctx, deadline)
}

type downloadWireBatch struct {
	mu               sync.Mutex
	current, maximum int
	clean            int
	growAfter        time.Time
	udp              bool
	timeouts         int
	timeoutShape     int
	srtt, rttvar     time.Duration
	rtoBackoff       time.Duration
}

func (b *downloadWireBatch) limit() int { b.mu.Lock(); defer b.mu.Unlock(); return b.current }

func (b *downloadWireBatch) failed(count int, err error) {
	if !b.udp || count <= 1 {
		return
	}
	var nerr net.Error
	if !errors.Is(err, errDNSResponseTruncated) && !(errors.As(err, &nerr) && nerr.Timeout()) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if count > b.current {
		return
	}
	if !errors.Is(err, errDNSResponseTruncated) {
		if b.timeoutShape != count {
			b.timeoutShape = count
			b.timeouts = 0
		}
		b.timeouts++
		if b.timeouts < 2 {
			return
		}
	}
	if count <= b.current {
		b.current = max(1, count/2)
	}
	b.clean = 0
	b.timeouts = 0
	b.timeoutShape = 0
	b.growAfter = time.Now().Add(5 * time.Second)
}

func (b *downloadWireBatch) succeeded(elapsed time.Duration) {
	if !b.udp {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.timeouts = 0
	b.timeoutShape = 0
	b.rtoBackoff = 0
	if elapsed > 0 {
		if b.srtt == 0 {
			b.srtt = elapsed
			b.rttvar = elapsed / 2
		} else {
			delta := elapsed - b.srtt
			if delta < 0 {
				delta = -delta
			}
			b.rttvar += (delta - b.rttvar) / 4
			b.srtt += (elapsed - b.srtt) / 8
		}
	}
	b.clean++
	if b.clean >= 32 && b.current < b.maximum && !time.Now().Before(b.growAfter) {
		b.current = min(b.maximum, b.current+max(1, b.current/4))
		b.clean = 0
		b.growAfter = time.Now().Add(5 * time.Second)
	}
}

func (b *downloadWireBatch) queryTimeout(maximum time.Duration) time.Duration {
	if maximum <= 0 {
		maximum = 5 * time.Second
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.udp || b.srtt == 0 {
		return maximum
	}
	return min(maximum, max(250*time.Millisecond, b.srtt+4*b.rttvar, b.rtoBackoff))
}

// A route can slow down after a fast RTT was learned. Back off the timeout
// until a successful sample can relearn it. Concurrent old-timeout failures
// cause only one increase, rather than multiplying the same loss burst.
func (b *downloadWireBatch) backoffTimeout(count int, used time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.udp || b.srtt == 0 || count > b.current || used <= 0 || used < b.rtoBackoff {
		return
	}
	if used > time.Duration(1<<62-1) {
		b.rtoBackoff = time.Duration(1<<63 - 1)
	} else {
		b.rtoBackoff = 2 * used
	}
}

// One attempt per failed logical batch per round. Healthy batches finish first;
// repair rounds reuse their spool and partial masks without re-fetching success.
// The success budget is bounded by chunkCount, failure budget by retries plus
// the number of UDP split steps. There is no nested DNS retry multiplier.
func transferDownload(r *txtResolver, cfg config, cache *resumeCache, sid string, completed map[int]struct{}, pb *progressBar, progress *downloadProgress) error {
	nBatches := cache.meta.BatchCount
	parallelism := cfg.parallelism
	if parallelism < 1 {
		parallelism = defaultDownloadParallelism
	}
	parallelism = min(parallelism, nBatches)
	control := newDownloadControl(parallelism)
	defer control.limiter.stop()
	progress.mu.Lock()
	progress.control = control
	progress.mu.Unlock()
	wire := &downloadWireBatch{current: cache.meta.BatchSize, maximum: cache.meta.BatchSize, udp: !r.useTCP}
	sizeAllowance := 0
	if wire.udp {
		sizeAllowance = 2 * bits.Len(uint(cache.meta.BatchSize-1))
	}
	retries := max(1, r.retries)
	if retries > (int(^uint(0)>>1)-sizeAllowance)/3 {
		return errors.New("download retry budget overflows")
	}
	failureBudget := 3*retries + sizeAllowance
	failures := make([]int, nBatches)
	batchErrors := make([]error, nBatches)
	pending := make([]int, 0, nBatches)
	var received atomic.Int64
	for batch := 0; batch < nBatches; batch++ {
		if _, ok := completed[batch]; ok {
			received.Add(int64(min(cache.meta.BatchSize, cache.meta.ChunkCount-batch*cache.meta.BatchSize)))
		} else {
			pending = append(pending, batch)
		}
	}
	if received.Load() > 0 {
		pb.render(int(received.Load()))
	}
	for round := 0; len(pending) > 0; round++ {
		jobs := make(chan int)
		var wg sync.WaitGroup
		for worker := 0; worker < min(parallelism, len(pending)); worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for batch := range jobs {
					if progress.ctx.Err() != nil {
						continue
					}
					batchErrors[batch] = fetchDownloadBatch(progress, r, cfg, cache, sid, batch, failures[batch], wire, control, &received, pb)
					if batchErrors[batch] != nil {
						failures[batch]++
					}
				}
			}()
		}
	feed:
		for _, batch := range pending {
			select {
			case jobs <- batch:
			case <-progress.ctx.Done():
				break feed
			}
		}
		close(jobs)
		wg.Wait()
		if cause := context.Cause(progress.ctx); cause != nil {
			pb.finish(int(received.Load()))
			return cause
		}
		next := pending[:0]
		var terminal error
		for _, batch := range pending {
			if err := batchErrors[batch]; err != nil {
				if failures[batch] >= failureBudget {
					if terminal == nil {
						terminal = fmt.Errorf("batch starting at chunk %d after %d failed attempts: %w", batch*cache.meta.BatchSize, failures[batch], err)
					}
				} else {
					next = append(next, batch)
				}
			}
		}
		if terminal != nil {
			pb.finish(int(received.Load()))
			return terminal
		}
		pending = next
		if len(pending) > 0 {
			timer := time.NewTimer(downloadRetryDelay(min(round+1, 8)))
			select {
			case <-progress.ctx.Done():
				timer.Stop()
				return context.Cause(progress.ctx)
			case <-timer.C:
			}
		}
	}
	pb.finish(int(received.Load()))
	return nil
}

func fetchDownloadBatch(p *downloadProgress, r *txtResolver, cfg config, cache *resumeCache, sid string, batch, attempt int, wire *downloadWireBatch, control *downloadControl, received *atomic.Int64, pb *progressBar) error {
	for {
		if cause := context.Cause(p.ctx); cause != nil {
			return cause
		}
		// Select the wire shape AFTER admission. Queued workers otherwise
		// retain oversized requests long after another worker shrinks it.
		if !control.limiter.acquire() {
			return context.Cause(p.ctx)
		}
		from, count, complete, err := cache.nextBatchPart(batch, wire.limit())
		if err != nil || complete {
			control.limiter.release()
			return err
		}
		args := []string{sid, strconv.Itoa(from)}
		endpoint := "d"
		if count > 1 {
			endpoint = "db"
			args = append(args, strconv.Itoa(count))
		}
		shard := protocol.AuthDomain(cfg.domain)
		if len(cfg.shardAuthDomains) > 0 {
			// Retry rotation belongs to this logical batch, independent of
			// other workers consuming the global shard rotor.
			shard = cfg.shardAuthDomains[(uint64(batch)+uint64(attempt))%uint64(len(cfg.shardAuthDomains))]
		}
		name := authenticatedName(cfg.pass, cfg.domain, shard, endpoint, args)
		started := time.Now()
		queryCtx, cancel := p.queryContext()
		usedTimeout := wire.queryTimeout(r.timeout)
		attemptCtx, attemptCancel := context.WithTimeout(queryCtx, usedTimeout)
		data, queryErr := r.queryOnceContext(attemptCtx, name)
		attemptCancel()
		cancel()
		if queryErr == nil {
			want, werr := cache.expectedBatchLength(batch, from, count)
			if werr != nil {
				queryErr = werr
			} else if len(data) != want {
				queryErr = fmt.Errorf("download part length %d, want %d", len(data), want)
			}
		}
		useful := int64(0)
		if queryErr == nil {
			useful = int64(len(data))
		}
		elapsed := time.Since(started)
		control.observeBytes(time.Now(), elapsed, useful, queryErr)
		if queryErr != nil {
			wire.failed(count, queryErr)
			var nerr net.Error
			if errors.As(queryErr, &nerr) && nerr.Timeout() {
				wire.backoffTimeout(count, usedTimeout)
			}
		}
		control.limiter.release()
		if queryErr != nil {
			return queryErr
		}
		if err := cache.saveBatchPart(batch, from, count, data); err != nil {
			return err
		}
		wire.succeeded(elapsed)
		p.mark()
		pb.render(int(received.Add(int64(count))))
	}
}
