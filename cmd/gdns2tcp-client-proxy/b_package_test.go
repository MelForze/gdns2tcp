package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// B2: the TCP-DNS fan-out must clamp to sane bounds — a fat-fingered
// -tcp-pool must neither deadlock the resolver nor spawn unbounded sockets.
func TestNewTCPPoolSizedClampsFanOut(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		want int
	}{
		{"auto-default", 0, tcpPoolConns},
		{"below-floor", 1, tcpPoolMinConns},
		{"exact-small", 5, 5},
		{"above-ceiling", 10000, tcpPoolMaxConns},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTCPPoolSized("scripted", tc.size)
			defer p.close()
			if got := len(p.conns); got != tc.want {
				t.Fatalf("len(conns)=%d want %d", got, tc.want)
			}
		})
	}
}

// B2: warm() must pre-dial the whole fan-out in the background so the first
// axchg rounds don't pay N sequential socket dials.
func TestTCPPoolWarmPreDialsFanOut(t *testing.T) {
	addr, stop := fakeTCPDNS(t)
	defer stop()
	const size = 4
	pool := newTCPPoolSized(addr, size)
	defer pool.close()

	var dials atomic.Int32
	baseDial := pool.dial
	pool.dial = func(a string, timeout time.Duration) (net.Conn, error) {
		dials.Add(1)
		return baseDial(a, timeout)
	}
	pool.warm(2 * time.Second)

	deadline := time.Now().Add(2 * time.Second)
	for dials.Load() < size && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := dials.Load(); got < size {
		t.Fatalf("warm dials=%d want %d", got, size)
	}
	// The warmed sockets must accept real exchanges.
	q, err := buildTXTQuery("test.example.com", 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.exchange(q, 2*time.Second); err != nil {
		t.Fatalf("exchange over warmed pool: %v", err)
	}
}

// B4: idle-poll pacing. The sweep pins both behaviors: the historical
// doubling ramp without a loss signal, and the immediate jump to pollMax
// after a loss backoff (idlePace enabled).
func TestPaceIdlePollDelay(t *testing.T) {
	const pollMin, pollMax = 20 * time.Millisecond, 100 * time.Millisecond

	// Ramp: 20 -> 40 -> 80 -> 100 (capped), never exceeding pollMax.
	delay := pollMin
	for _, want := range []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, pollMax, pollMax} {
		delay = paceIdlePollDelay(delay, pollMax, false, true)
		if delay != want {
			t.Fatalf("ramp next=%v want %v", delay, want)
		}
	}
	if got := paceIdlePollDelay(pollMin, pollMax, false, false); got != 2*pollMin {
		t.Fatalf("idlePace=false ramp next=%v want %v", got, 2*pollMin)
	}
	// Loss backoff + idlePace: straight to the ceiling from any point.
	for _, from := range []time.Duration{pollMin, 2 * pollMin, pollMax} {
		if got := paceIdlePollDelay(from, pollMax, true, true); got != pollMax {
			t.Fatalf("loss-paced from=%v got=%v want pollMax=%v", from, got, pollMax)
		}
	}
	// Loss backoff with idlePace disabled keeps the old ramp (A/B switch).
	if got := paceIdlePollDelay(pollMin, pollMax, true, false); got != 2*pollMin {
		t.Fatalf("idlePace=false loss ramp got=%v want %v", got, 2*pollMin)
	}
}
