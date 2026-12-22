package main

import (
	"errors"
	"testing"
	"time"
)

func TestDownloadControlReducesAndRecoversWithinCeiling(t *testing.T) {
	c := newDownloadControl(8)
	now := time.Now().Add(time.Second)
	for i := 0; i < 4; i++ {
		c.observe(now, 50*time.Millisecond, errors.New("SERVFAIL"))
	}
	if got := c.current; got != 4 {
		t.Fatalf("overloaded path still permits %d queries, want 4", got)
	}
	for i := 0; i < 4; i++ {
		c.observe(now.Add(5*time.Second), 50*time.Millisecond, nil)
	}
	if got := c.current; got != 5 {
		t.Fatalf("healthy path did not recover gradually: %d", got)
	}
	for window := 6; window < 15; window++ {
		for i := 0; i < 4; i++ {
			c.observe(now.Add(time.Duration(window)*time.Second), 50*time.Millisecond, nil)
		}
	}
	if c.current != 8 {
		t.Fatalf("ceiling/recovery: %d, want 8", c.current)
	}
	for window := 15; window < 25; window++ {
		for i := 0; i < 4; i++ {
			c.observe(now.Add(time.Duration(window)*time.Second), time.Second, errors.New("timeout"))
		}
	}
	if c.current != 1 {
		t.Fatalf("path must be able to reduce to one query: %d", c.current)
	}
}

func TestDownloadControlWaitsBeforeProbingCongestedPath(t *testing.T) {
	c := newDownloadControl(8)
	now := time.Now().Add(time.Second)
	for i := 0; i < 4; i++ {
		c.observe(now, time.Millisecond, errors.New("SERVFAIL"))
	}
	for window := 1; window < 5; window++ {
		for i := 0; i < 4; i++ {
			c.observe(now.Add(time.Duration(window)*time.Second), time.Millisecond, nil)
		}
		if c.current != 4 {
			t.Fatal("healthy responses immediately retriggered an overloaded concurrency level")
		}
	}
}

func TestDownloadControlRampsUpHealthyPathWithoutLongStartup(t *testing.T) {
	c := newDownloadControl(64)
	now := time.Now().Add(time.Second)
	for window := 0; window < 3; window++ {
		for i := 0; i < 4; i++ {
			c.observe(now.Add(time.Duration(window)*time.Second), time.Millisecond, nil)
		}
	}
	if c.current != 64 {
		t.Fatalf("healthy download still below ceiling after three clean windows: %d", c.current)
	}
}

func TestDownloadControlDetectsRTTInflation(t *testing.T) {
	c := newDownloadControl(32)
	now := time.Now().Add(time.Second)
	for i := 0; i < 4; i++ {
		c.observe(now, 20*time.Millisecond, nil)
	}
	before := c.current
	for i := 0; i < 4; i++ {
		c.observe(now.Add(time.Second), 100*time.Millisecond, nil)
	}
	if c.current >= before {
		t.Fatalf("RTT inflated fivefold without reducing concurrency: %d -> %d", before, c.current)
	}
}

func TestDownloadControlHonorsConfiguredCeilings(t *testing.T) {
	for _, ceiling := range []int{1, 2, 3, 8, 32, 64, 128} {
		c := newDownloadControl(ceiling)
		now := time.Now().Add(time.Second)
		for window := 0; window < 30; window++ {
			for i := 0; i < 4; i++ {
				c.observe(now.Add(time.Duration(window)*time.Second), time.Millisecond, nil)
			}
			if c.current > ceiling {
				t.Fatalf("ceiling %d exceeded: %d", ceiling, c.current)
			}
		}
		if c.current != ceiling {
			t.Fatalf("healthy path did not recover to ceiling %d: %d", ceiling, c.current)
		}
	}
}

func TestDownloadControlSingleWorkerAndSparseSamples(t *testing.T) {
	c := newDownloadControl(1)
	now := time.Now().Add(time.Second)
	for i := 0; i < 8; i++ {
		c.observe(now.Add(time.Duration(i)*time.Second), time.Second, errors.New("timeout"))
	}
	if c.current != 1 || !c.limiter.acquire() {
		t.Fatal("single worker was disabled")
	}
	c.limiter.release()
	c = newDownloadControl(32)
	for i := 0; i < 3; i++ {
		c.observe(now.Add(time.Hour), time.Millisecond, errors.New("timeout"))
	}
	if c.current != 8 {
		t.Fatal("sparse samples changed concurrency")
	}
}

func TestDownloadRetryDelayIsBounded(t *testing.T) {
	for attempt := 1; attempt <= 3; attempt++ {
		base := time.Duration(attempt) * retryBackoff
		for i := 0; i < 50; i++ {
			got := downloadRetryDelay(attempt)
			if got < base || got > base+base/2 {
				t.Fatalf("attempt %d delay %v outside [%v, %v]", attempt, got, base, base+base/2)
			}
		}
	}
}

func TestDownloadControlRecoversAfterPermanentRTTChange(t *testing.T) {
	c := newDownloadControl(8)
	now := time.Now().Add(time.Second)
	for window := 0; window < 12; window++ {
		latency := 20 * time.Millisecond
		if window > 0 {
			latency = 200 * time.Millisecond
		}
		for i := 0; i < 4; i++ {
			c.observe(now.Add(time.Duration(window)*time.Second), latency, nil)
		}
	}
	if c.current <= 1 {
		t.Fatal("old RTT baseline permanently pinned a healthy path to one query")
	}
}

func TestDownloadControlKeepsImprovingGoodputDespiteHigherRTT(t *testing.T) {
	for _, tc := range []struct {
		name      string
		responses int
		bytes     int64
	}{
		{name: "larger responses", responses: 4, bytes: 200},
		{name: "more completions", responses: 8, bytes: 100},
		{name: "small improvement", responses: 4, bytes: 101},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newDownloadControl(64)
			start := time.Unix(1, 0)
			c.windowStart = start
			for i := 0; i < 4; i++ {
				c.observeBytes(start.Add(time.Second), 20*time.Millisecond, 100, nil)
			}
			before := c.current
			for i := 0; i < tc.responses; i++ {
				now := start.Add(2*time.Second - time.Nanosecond)
				if i == tc.responses-1 {
					now = start.Add(2 * time.Second)
				}
				c.observeBytes(now, 100*time.Millisecond, tc.bytes, nil)
			}
			if c.current < before {
				t.Fatalf("useful encoded goodput improved, but fivefold RTT cut concurrency %d -> %d", before, c.current)
			}
		})
	}
}

func TestDownloadControlMeasuresGoodputOverWallTime(t *testing.T) {
	c := newDownloadControl(64)
	start := time.Unix(1, 0)
	c.windowStart = start
	for i := 0; i < 4; i++ {
		c.observeBytes(start.Add(time.Second), 20*time.Millisecond, 100, nil)
	}
	before := c.current
	for i := 0; i < 4; i++ {
		c.observeBytes(start.Add(5*time.Second), 100*time.Millisecond, 200, nil)
	}
	if c.current >= before {
		t.Fatalf("useful encoded goodput fell 400 -> 200 B/s despite larger responses: %d -> %d", before, c.current)
	}
}

func TestDownloadControlIgnoresBytesFromFailedAttempts(t *testing.T) {
	c := newDownloadControl(64)
	start := time.Unix(1, 0)
	c.windowStart = start
	for i := 0; i < 4; i++ {
		c.observeBytes(start.Add(time.Second), 20*time.Millisecond, 100, nil)
	}
	before := c.current
	for i := 0; i < 3; i++ {
		c.observeBytes(start.Add(2*time.Second), 100*time.Millisecond, 20, nil)
	}
	c.observeBytes(start.Add(2*time.Second), time.Second, 1000000, errors.New("unverified response"))
	if c.current >= before {
		t.Fatalf("bytes from a failed attempt hid the 400 -> 60 B/s useful-goodput loss: %d -> %d", before, c.current)
	}
}

func TestDownloadControlErrorsStillCutImprovingGoodput(t *testing.T) {
	c := newDownloadControl(64)
	start := time.Unix(1, 0)
	c.windowStart = start
	for i := 0; i < 4; i++ {
		c.observeBytes(start.Add(time.Second), 20*time.Millisecond, 100, nil)
	}
	before := c.current
	for i := 0; i < 2; i++ {
		c.observeBytes(start.Add(2*time.Second), 20*time.Millisecond, 1000, nil)
	}
	for i := 0; i < 2; i++ {
		c.observeBytes(start.Add(2*time.Second), time.Second, 0, errors.New("timeout"))
	}
	if c.current >= before {
		t.Fatalf("50%% errors did not back off despite improving useful goodput: %d -> %d", before, c.current)
	}
}

func TestDownloadControlByteObservationsPreserveFastStartup(t *testing.T) {
	c := newDownloadControl(64)
	start := time.Unix(1, 0)
	c.windowStart = start
	for window, want := range []int{16, 32, 64} {
		for i := 0; i < 4; i++ {
			c.observeBytes(start.Add(time.Duration(window+1)*time.Second), 20*time.Millisecond, 100, nil)
		}
		if c.current != want {
			t.Fatalf("clean startup window %d permits %d queries, want %d", window, c.current, want)
		}
	}
}

func TestDownloadControlByteObservationsRelearnPermanentRTT(t *testing.T) {
	c := newDownloadControl(8)
	start := time.Unix(1, 0)
	c.windowStart = start
	for window := 0; window < 12; window++ {
		elapsed := 20 * time.Millisecond
		if window > 0 {
			elapsed = 200 * time.Millisecond
		}
		for i := 0; i < 4; i++ {
			c.observeBytes(start.Add(time.Duration(window+1)*time.Second), elapsed, 100, nil)
		}
	}
	if c.current <= 1 {
		t.Fatal("constant useful goodput and permanent RTT change pinned the controller to one query")
	}
}
