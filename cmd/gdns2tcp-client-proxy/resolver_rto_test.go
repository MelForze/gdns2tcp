package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPResolverLearnsLostPacketTimeoutOnBothQueryPaths(t *testing.T) {
	for _, cancellable := range []bool{false, true} {
		name := "poll"
		if cancellable {
			name = "axchg"
		}
		t.Run(name, func(t *testing.T) {
			ip, port := startProxyTXTStub(t, func(name string) (string, bool) { return "OK", !strings.HasPrefix(name, "drop.") })
			r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1})
			defer r.close()
			for i := 0; i < 3; i++ {
				if _, err := r.query("warm.test"); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				var err error
				if cancellable {
					_, err = r.queryStringsNoRetryCancel("drop.test", nil, make(chan struct{}))
				} else {
					_, err = r.query("drop.test")
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "timeout") {
					t.Fatalf("expected timeout, got %v", err)
				}
				if elapsed := time.Since(start); elapsed < 225*time.Millisecond || elapsed > 800*time.Millisecond {
					t.Fatalf("learned timeout=%v", elapsed)
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("lost UDP packet retained the default 5s timeout after fast samples")
			}
		})
	}
}

func TestUDPResolverRecoversFromRTTStep(t *testing.T) {
	var slow atomic.Bool
	ip, port := startProxyTXTStub(t, func(string) (string, bool) {
		if slow.Load() {
			time.Sleep(800 * time.Millisecond)
		}
		return "OK", true
	})
	r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1})
	defer r.close()
	for i := 0; i < 3; i++ {
		if _, err := r.query("warm.test"); err != nil {
			t.Fatal(err)
		}
	}
	slow.Store(true)
	start := time.Now()
	if _, err := r.query("step.test"); err == nil {
		t.Fatal("first RTT-step query should time out at the learned-floor deadline")
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("first RTT step did not use learned timeout: %v", elapsed)
	}
	if _, err := r.query("recovery.test"); err != nil {
		t.Fatalf("timeout backoff did not recover the slower route: %v", err)
	}
	if _, err := r.query("relearned.test"); err != nil {
		t.Fatalf("successful slower response did not relearn RTT: %v", err)
	}
}

func TestUDPResolverCancellationIsNotTimeout(t *testing.T) {
	ip, port := startProxyTXTStub(t, func(string) (string, bool) { return "OK", true })
	r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1})
	defer r.close()
	if _, err := r.query("warm.test"); err != nil {
		t.Fatal(err)
	}
	cancel := make(chan struct{})
	close(cancel)
	_, err := r.queryStringsNoRetryCancel("cancel.test", nil, cancel)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TCP twins of the RTO tests above. TCP used to short-circuit the estimator
// and hand every attempt the fixed 5s default, so a forwarding resolver that
// drops a few percent of answers throttled bulk transfer to a crawl: each
// loss cost a full 5s. The estimator must learn, back off and recover on TCP
// exactly like on UDP.
func TestTCPResolverLearnsLostPacketTimeoutOnBothQueryPaths(t *testing.T) {
	for _, cancellable := range []bool{false, true} {
		name := "poll"
		if cancellable {
			name = "axchg"
		}
		t.Run(name, func(t *testing.T) {
			ip, port := startProxyTXTStubTCP(t, func(name string) (string, bool) { return "OK", !strings.HasPrefix(name, "drop.") })
			r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1, tcp: true})
			defer r.close()
			for i := 0; i < 3; i++ {
				if _, err := r.query("warm.test"); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				var err error
				if cancellable {
					_, err = r.queryStringsNoRetryCancel("drop.test", nil, make(chan struct{}))
				} else {
					_, err = r.query("drop.test")
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "timeout") {
					t.Fatalf("expected timeout, got %v", err)
				}
				if elapsed := time.Since(start); elapsed < 225*time.Millisecond || elapsed > 800*time.Millisecond {
					t.Fatalf("learned timeout=%v", elapsed)
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("lost TCP response retained the default 5s timeout after fast samples")
			}
		})
	}
}

func TestTCPResolverRecoversFromRTTStep(t *testing.T) {
	var slow atomic.Bool
	ip, port := startProxyTXTStubTCP(t, func(string) (string, bool) {
		if slow.Load() {
			time.Sleep(800 * time.Millisecond)
		}
		return "OK", true
	})
	r := newTxtResolver(config{dnsServer: ip, dnsPort: port, retries: 1, tcp: true})
	defer r.close()
	for i := 0; i < 3; i++ {
		if _, err := r.query("warm.test"); err != nil {
			t.Fatal(err)
		}
	}
	slow.Store(true)
	start := time.Now()
	if _, err := r.query("step.test"); err == nil {
		t.Fatal("first RTT-step query should time out at the learned-floor deadline")
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("first RTT step did not use learned timeout: %v", elapsed)
	}
	if _, err := r.query("recovery.test"); err != nil {
		t.Fatalf("timeout backoff did not recover the slower route: %v", err)
	}
	if _, err := r.query("relearned.test"); err != nil {
		t.Fatalf("successful slower response did not relearn RTT: %v", err)
	}
}
