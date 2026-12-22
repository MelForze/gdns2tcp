package main

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The hedge duplicate exists to eat the RTO penalty of a lost answer: the
// first copy disappears like under a lossy forwarding resolver, the delayed
// duplicate brings the response back within the hedge delay instead of one
// full lost-packet timeout.
func TestHedgeDuplicateSurvivesSingleDroppedAnswer(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		counts[name]++
		if counts[name] == 1 {
			return "", false // swallow the first copy like a lossy forwarder
		}
		return "OK", true
	})
	r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1})
	defer r.close()

	start := time.Now()
	segs, err := r.queryStringsNoRetry("hedge.test")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hedged query lost to a single dropped answer: %v", err)
	}
	if strings.Join(segs, "") != "OK" {
		t.Fatalf("wrong hedge payload: %q", segs)
	}
	// The duplicate fires at hedgeMinDelay (120ms), not at the RTO floor
	// (250ms) and certainly not at the retired 500ms.
	if elapsed > 2*time.Second {
		t.Fatalf("hedged recovery too slow: %v", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	total := 0
	for _, n := range counts {
		total += n
	}
	if total != 2 {
		t.Fatalf("want exactly 2 wire queries (primary + hedge), got %d", total)
	}
}

// With a lazy primary resolver and an explicit -ds2, the hedge half rescues
// the query outright — the failure mode of "the intermediate DNS fell over".
func TestHedgeRescuesDeadPrimaryViaDs2(t *testing.T) {
	var primaryQueries atomic.Int32
	pip, pport := startProxyTXTStub(t, func(string) (string, bool) {
		primaryQueries.Add(1)
		return "", false // never answers
	})
	hip, hport := startProxyTXTStub(t, func(string) (string, bool) {
		return "RESCUED", true
	})
	r := newTxtResolver(config{dnsServer: pip, dnsPort: pport, dnsServer2: hip, dnsPort2: hport, retries: 1})
	defer r.close()
	if r.hedgeHostPort == "" {
		t.Fatal("resolver lost the -ds2 target")
	}

	start := time.Now()
	segs, err := r.queryStringsNoRetry("rescue.test")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hedge target did not rescue the query: %v", err)
	}
	if strings.Join(segs, "") != "RESCUED" {
		t.Fatalf("wrong rescue payload: %q", segs)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("rescue path too slow: %v", elapsed)
	}
	if got := primaryQueries.Load(); got != 1 {
		t.Fatalf("primary must receive exactly 1 query, got %d", got)
	}
}

// On a healthy path the hedge must stay dormant: no duplicate queries, no
// doubled load toward rate-limiting resolvers.
func TestHedgeDormantOnHealthyPath(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		counts[name]++
		return "OK", true
	})
	r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1})
	defer r.close()

	for i := 0; i < 5; i++ {
		if _, err := r.queryStringsNoRetry("healthy-" + strconv.Itoa(i) + ".test"); err != nil {
			t.Fatal(err)
		}
	}
	// Wait past the hedge delay so an accidental duplicate would be visible.
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(counts) != 5 {
		t.Fatalf("want 5 distinct queries, got %d", len(counts))
	}
	for name, n := range counts {
		if n != 1 {
			t.Fatalf("healthy query %s duplicated %d times", name, n)
		}
	}
}
