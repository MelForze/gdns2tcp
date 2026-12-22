package dnsserver

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics collects the server-wide operational counters that previously
// existed only as log lines (roadmap N1: "long-running deployments are
// blind today"). Everything is atomic — hot paths pay one uncontended add
// per event, and the /metrics handler reads a snapshot without locking any
// request path. The endpoint is served by -metrics-addr (cmd/gdns2tcp).
type Metrics struct {
	started time.Time

	QueriesTotal atomic.Int64 // every dispatched TXT query
	AuthFailures atomic.Int64 // HMAC/session-MAC rejections on dispatched commands
	NonceReplays atomic.Int64 // duplicate nonces answered idempotently (aread/axchg)

	DownloadsInitiated atomic.Int64 // dinit download states created
	CacheBuilds        atomic.Int64 // full download-cache builds (cold dinit)
	CacheHits          atomic.Int64 // readCacheChunks served from a live entry
	CacheMisses        atomic.Int64 // readCacheChunks: no live entry for the key
	UploadsCompleted   atomic.Int64
	UploadsFailed      atomic.Int64

	TunnelsOpened    atomic.Int64
	TunnelsClosed    atomic.Int64
	SOCKSConnections atomic.Int64
	SOCKSAuthFails   atomic.Int64

	// OperatorWriteFails counts terminal failures of commitOperatorWrite —
	// the ONLY three causes that tear a live tunnel down (EPIPE / write
	// deadline / short writev). This is deliberately separate from
	// TunnelsClosed (which covers every teardown reason) so a flood of
	// operator-socket deaths is measurable AS ITSELF instead of being buried
	// in a generic counter or a sea of log lines.
	OperatorWriteFails atomic.Int64

	commandsMu sync.RWMutex
	commands   map[string]*atomic.Int64
}

func newMetrics() *Metrics {
	return &Metrics{
		started:  time.Now(),
		commands: make(map[string]*atomic.Int64),
	}
}

// command limits metric cardinality before allocating a counter. QNAME
// command labels are unauthenticated input, including artifact aliases.
func (m *Metrics) command(name string) *atomic.Int64 {
	switch name {
	case "test", "c", "dinit", "dmeta", "d", "db", "apoll", "aopen", "astatus",
		"aread", "awrite", "aclose", "aeof", "axchg", "rconnect", "uinit", "u", "client", "cl",
		"boot", "boot-proxy", "boot-ps1", "pboot", "pboot-ps1", "pboot-proxy", "lazy", "base64":
	default:
		switch {
		case strings.HasPrefix(name, "client-"):
			name = "client"
		case strings.HasPrefix(name, "cl-"):
			name = "cl"
		case strings.HasPrefix(name, "clb-"):
			name = "clb"
		default:
			name = "unknown"
		}
	}
	m.commandsMu.RLock()
	c, ok := m.commands[name]
	m.commandsMu.RUnlock()
	if ok {
		return c
	}
	m.commandsMu.Lock()
	defer m.commandsMu.Unlock()
	if c, ok = m.commands[name]; ok {
		return c
	}
	c = new(atomic.Int64)
	m.commands[name] = c
	return c
}

// Handler serves the Prometheus text exposition of the counters.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(m.writeMetrics)
}

func (m *Metrics) writeMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	counter := func(name, help string, v int64) {
		fmt.Fprintf(w, "# HELP gdns2tcp_%s %s\n# TYPE gdns2tcp_%s counter\ngdns2tcp_%s %d\n", name, help, name, name, v)
	}
	fmt.Fprintf(w, "# HELP gdns2tcp_uptime_seconds Server uptime in seconds.\n# TYPE gdns2tcp_uptime_seconds gauge\ngdns2tcp_uptime_seconds %.0f\n", time.Since(m.started).Seconds())
	counter("queries_total", "Total dispatched TXT queries.", m.QueriesTotal.Load())
	counter("auth_failures_total", "HMAC or session-MAC rejections on dispatched commands.", m.AuthFailures.Load())
	counter("nonce_replays_total", "Duplicate aread/axchg nonces answered idempotently from the response cache.", m.NonceReplays.Load())
	counter("downloads_initiated_total", "Download states created via dinit.", m.DownloadsInitiated.Load())
	counter("cache_builds_total", "Full download-cache builds (cold dinit).", m.CacheBuilds.Load())
	counter("cache_hits_total", "Download-cache chunk reads served from a live entry.", m.CacheHits.Load())
	counter("cache_misses_total", "Download-cache chunk reads with no live entry for the key.", m.CacheMisses.Load())
	counter("uploads_completed_total", "Uploads finalized successfully.", m.UploadsCompleted.Load())
	counter("uploads_failed_total", "Uploads that failed during finalization.", m.UploadsFailed.Load())
	counter("tunnels_opened_total", "Reverse-SOCKS tunnels created via SOCKS CONNECT.", m.TunnelsOpened.Load())
	counter("tunnels_closed_total", "Reverse-SOCKS tunnels closed.", m.TunnelsClosed.Load())
	counter("operator_write_fails_total", "Terminal commitOperatorWrite failures (EPIPE / write deadline / short writev) — the ERR write class measured by counter, not log volume.", m.OperatorWriteFails.Load())
	counter("socks_connections_total", "SOCKS5 operator connections accepted.", m.SOCKSConnections.Load())
	counter("socks_auth_failures_total", "SOCKS5 username/password negotiation failures.", m.SOCKSAuthFails.Load())
	fmt.Fprintf(w, "# HELP gdns2tcp_command_total Dispatched commands by name.\n# TYPE gdns2tcp_command_total counter\n")
	m.commandsMu.RLock()
	names := make([]string, 0, len(m.commands))
	values := make(map[string]int64, len(m.commands))
	for name := range m.commands {
		names = append(names, name)
		values[name] = m.commands[name].Load()
	}
	m.commandsMu.RUnlock()
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "gdns2tcp_command_total{command=%q} %d\n", name, values[name])
	}
}

// MetricsHandler exposes the Prometheus text endpoint served by
// -metrics-addr. Returns nil when the server carries no metrics (never in
// practice — New always creates them).
func (s *Server) MetricsHandler() http.Handler {
	if s.metrics == nil {
		return nil
	}
	return s.metrics.Handler()
}
