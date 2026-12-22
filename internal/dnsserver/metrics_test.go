package dnsserver

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gdns2tcp/internal/protocol"
)

// TestMetricsHandlerCounters guards roadmap N1: the /metrics endpoint must
// expose the operational counters (per-command dispatch, queries) in
// Prometheus text format without any authentication — it is intended to be
// bound to loopback by -metrics-addr.
func TestMetricsHandlerCounters(t *testing.T) {
	s := newTestServer(t, func(cfg *Config) {
		cfg.AllowList = true
	})
	// Dispatch one real command through the normal path.
	name := protocol.JoinName(testDomain, "test", []string{"EnCoDiNg"})
	answer := s.handleTXT(name, "203.0.113.9")
	if len(answer) == 0 {
		t.Fatal("testConnection returned no answer")
	}
	rec := httptest.NewRecorder()
	s.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"gdns2tcp_queries_total 1",
		"gdns2tcp_command_total{command=\"test\"} 1",
		"gdns2tcp_uptime_seconds",
		"# TYPE gdns2tcp_cache_hits_total counter",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics body missing %q\nbody:\n%s", want, body)
		}
	}
	// A second dispatch must increment, not reset.
	_ = s.handleTXT(name, "203.0.113.9")
	rec = httptest.NewRecorder()
	s.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "gdns2tcp_queries_total 2") {
		t.Fatalf("queries_total did not increment:\n%s", rec.Body.String())
	}
}

// TestSocksPerIPConnectionCap guards the F-1 hardening: the per-source-IP
// concurrent-connection limiter must admit up to the cap, refuse past it,
// and free the slot on release. limit <= 0 means unlimited.
func TestSocksPerIPConnectionCap(t *testing.T) {
	r := newReverseState(0, 0, 0, 2, log.New(io.Discard, "", 0))
	const ip = "203.0.113.7"
	if !r.acquireConnPerIP(ip, r.maxConnPerIP) {
		t.Fatal("first acquire refused")
	}
	if !r.acquireConnPerIP(ip, r.maxConnPerIP) {
		t.Fatal("second acquire refused at cap 2")
	}
	if r.acquireConnPerIP(ip, r.maxConnPerIP) {
		t.Fatal("acquire past cap succeeded")
	}
	// A different IP is unaffected.
	if !r.acquireConnPerIP("203.0.113.8", r.maxConnPerIP) {
		t.Fatal("second IP refused by first IP's cap")
	}
	r.releaseConnPerIP(ip)
	if !r.acquireConnPerIP(ip, r.maxConnPerIP) {
		t.Fatal("acquire after release refused")
	}
	// Unlimited mode.
	for i := 0; i < 100; i++ {
		if !r.acquireConnPerIP(ip, 0) {
			t.Fatalf("unlimited acquire refused at %d", i)
		}
	}
}
