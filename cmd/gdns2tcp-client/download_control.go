package main

import (
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"time"
)

// downloadControl observes individual DNS attempts, including retries. Slots
// are released before backoff, so reducing the limit also throttles retries.
// No timer goroutine is needed: completions drive the observation windows.
type downloadControl struct {
	mu                  sync.Mutex
	limiter             *uploadLimiter
	current, maximum    int
	congested           bool
	windowStart         time.Time
	growthAfter         time.Time
	successes, failures int64
	latency             time.Duration
	usefulBytes         int64
	goodput             float64
	healthyRTT          time.Duration
}

func newDownloadControl(maximum int) *downloadControl {
	maximum = max(1, maximum)
	initial := min(8, maximum)
	return &downloadControl{limiter: newUploadLimiter(initial), current: initial,
		maximum: maximum, windowStart: time.Now()}
}

// observe preserves the byte-unaware API for legacy callers. Without useful
// byte measurements the RTT/error policy remains conservative.
func (c *downloadControl) observe(now time.Time, elapsed time.Duration, err error) {
	c.observeBytes(now, elapsed, 0, err)
}

// observeBytes receives one actual DNS attempt. Callers must pass only verified
// encoded payload bytes; failed attempts never contribute useful bytes. Goodput
// is aggregate bytes per wall-clock window, not bytes divided by summed RTTs,
// because requests overlap and a larger window may deliver more despite queueing.
func (c *downloadControl) observeBytes(now time.Time, elapsed time.Duration, usefulBytes int64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.failures++
	} else {
		c.successes++
		c.latency += elapsed
		c.usefulBytes += max(0, usefulBytes)
	}
	total := c.successes + c.failures
	windowDuration := now.Sub(c.windowStart)
	if total < 4 || windowDuration < time.Second {
		return
	}
	rate := float64(c.failures) / float64(total)
	var mean time.Duration
	if c.successes > 0 {
		mean = c.latency / time.Duration(c.successes)
	}
	goodput := float64(c.usefulBytes) / windowDuration.Seconds()
	// RTT growth can be the cost of a productive concurrency increase. Only
	// treat it as congestion when the completed window fails to improve useful
	// throughput. High errors still cause backoff regardless of useful bytes.
	slow := c.healthyRTT > 0 && mean > 3*c.healthyRTT && goodput <= c.goodput
	if slow && c.current == 1 && rate < .05 && c.successes >= 4 {
		// With a single outstanding query there is no self-induced queue.
		// Relearn a persistent route change instead of staying at one forever.
		c.healthyRTT = mean
		slow = false
	}
	next := c.current
	if rate > .3 || slow {
		c.congested = true
		next = max(1, c.current/2)
		// Avoid a rapid reduce/recover loop on recursive resolver limits.
		// A few clean answers do not establish that the overload has cleared.
		c.growthAfter = now.Add(5 * time.Second)
	} else if rate < .05 && c.successes >= 4 && !now.Before(c.growthAfter) {
		next = min(c.maximum, c.current+max(1, c.current/4))
		if !c.congested {
			// Ramp up quickly until the path first shows congestion, instead
			// of paying ten seconds of conservative recovery on every file.
			next = min(c.maximum, 2*c.current)
		}
		if c.healthyRTT == 0 {
			c.healthyRTT = mean
		} else {
			// Track gradual path changes without normalizing a sudden queue spike.
			c.healthyRTT += (mean - c.healthyRTT) / 8
		}
	}
	if next != c.current {
		fmt.Fprintf(os.Stderr, "download DNS parallelism: %d -> %d (errors %.0f%%, mean RTT %s, useful %.0f B/s)\n",
			c.current, next, rate*100, mean.Round(time.Millisecond), goodput)
		c.current = next
		c.limiter.set(next)
	}
	c.windowStart = now
	c.goodput = goodput
	c.successes, c.failures, c.latency, c.usefulBytes = 0, 0, 0, 0
}

// Keep retries finite and desynchronize workers sharing the same resolver.
func downloadRetryDelay(attempt int) time.Duration {
	base := time.Duration(max(1, attempt)) * retryBackoff
	return base + time.Duration(rand.Int64N(int64(base/2)+1))
}
