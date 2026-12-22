package dnsserver

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type registeringMetricsWriter struct {
	*httptest.ResponseRecorder
	metrics *Metrics
	once    sync.Once
	blocked bool
}

func (w *registeringMetricsWriter) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), "gdns2tcp_command_total{command=") {
		w.once.Do(func() {
			done := make(chan struct{})
			go func() { w.metrics.command("dinit").Add(1); close(done) }()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
				w.blocked = true
			}
		})
	}
	return w.ResponseRecorder.Write(p)
}

func TestMetricsScrapeDoesNotBlockCommandRegistration(t *testing.T) {
	m := newMetrics()
	m.command("test").Add(1)
	m.command("c").Add(1)
	w := &registeringMetricsWriter{ResponseRecorder: httptest.NewRecorder(), metrics: m}
	done := make(chan struct{})
	go func() { m.writeMetrics(w, httptest.NewRequest("GET", "/metrics", nil)); close(done) }()
	select {
	case <-done:
		if w.blocked {
			t.Fatal("HTTP metrics write blocked DNS command registration")
		}
	case <-time.After(time.Second):
		t.Fatal("metrics scrape deadlocked with concurrent command registration")
	}
}
