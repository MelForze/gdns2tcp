package main

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

// agentMetrics collects the client-proxy side of the tunnel — the numbers an
// operator needs when a bulk transfer feels slow and the only previous
// evidence was log lines (UPGRADE.md A3). Everything is atomic: hot paths pay
// one uncontended add per event and the /metrics handler reads a snapshot
// without locking any request path. Served by -metrics-addr in the
// Prometheus text format, mirroring internal/dnsserver/metrics.go.
type agentMetrics struct {
	started time.Time

	// Axchg round accounting: one round combines one awrite chunk (or none)
	// with one aread pull.
	Rounds          atomic.Int64 // successful rounds
	RoundsBytesUp   atomic.Int64 // plaintext bytes handed to awrite (op->agent)
	RoundsBytesDown atomic.Int64 // plaintext bytes Delivered to the local target (exactly-once)
	WireBytesDown   atomic.Int64 // plaintext bytes received in read payloads, duplicates included
	DownDupChunks   atomic.Int64 // read payloads that repeated an already-received seq
	TransportFails  atomic.Int64 // transient fails that were retried (lossy DNS)
	FatalFails      atomic.Int64 // server-side terminal states / protocol errors
	QueryTimeouts   atomic.Int64 // resolver attempts that burned their whole budget
	HedgeFired      atomic.Int64 // duplicate queries launched by hedging (A1)
	StreamsActive   atomic.Int64 // currently open reverse tunnels
	StreamsOpened   atomic.Int64
	PollsEmpty      atomic.Int64 // readEmpty axchg rounds (idle polls)
	WorkersActive   atomic.Int64 // A2 tuner: worker goroutines carrying rounds
	WorkersCeiling  atomic.Int64 // A2 tuner: current fan-out ceiling
	// C1 ADDITIONAL-section uplink: how many write runs rode (and were acked
	// on) the bundled presentation, and how many tunnels silently fell back
	// to classic QNAME chunks. A healthy preserved channel shows acks > 0 and
	// fallbacks == 0; a rollback counter stuck at the tunnel count means the
	// route cannot carry bundles at all.
	ExtraUplinkBundleAcks atomic.Int64
	ExtraUplinkFallbacks  atomic.Int64
}

func newAgentMetrics() *agentMetrics {
	return &agentMetrics{started: time.Now()}
}

// round accounts one successful axchg round. Read payload bytes are counted
// separately from delivery: the wire counter adds every payload the round
// returned (including a re-sent chunk the seq reorder will drop), while the
// bytes_down counter is only advanced by deliveredDown once the bytes have
// actually been written to the local target (O3: the counter must equal the
// delivered byte count — duplicate re-pulls used to inflate it 1.2-2.4x).
func (m *agentMetrics) round(got exchangeResult, wrote int) {
	if m == nil {
		return
	}
	m.Rounds.Add(1)
	m.RoundsBytesUp.Add(int64(wrote))
	m.WireBytesDown.Add(int64(len(got.readData)))
	if got.readEmpty {
		m.PollsEmpty.Add(1)
	}
}

// extraUplinkBundleAck counts one write run acknowledged on the bundled
// (ADDITIONAL) presentation.
func (m *agentMetrics) extraUplinkBundleAck() {
	if m == nil {
		return
	}
	m.ExtraUplinkBundleAcks.Add(1)
}

// extraUplinkFallback counts one silent downgrade of a tunnel to classic
// QNAME chunks (the ADDITIONAL channel died or never worked).
func (m *agentMetrics) extraUplinkFallback() {
	if m == nil {
		return
	}
	m.ExtraUplinkFallbacks.Add(1)
}

// deliveredDown counts bytes written to the local target — exactly-once, in
// stream order, after the target write succeeded.
func (m *agentMetrics) deliveredDown(n int) {
	if m == nil || n <= 0 {
		return
	}
	m.RoundsBytesDown.Add(int64(n))
}

// downDuplicateChunk counts a read payload whose seq the reorder buffer had
// already seen: a duplicate delivery (retransmit, hedged answer or an
// unwanted re-pull) that the target never sees twice.
func (m *agentMetrics) downDuplicateChunk() {
	if m == nil {
		return
	}
	m.DownDupChunks.Add(1)
}

func (m *agentMetrics) transportFail() {
	if m == nil {
		return
	}
	m.TransportFails.Add(1)
}

func (m *agentMetrics) fatalFail() {
	if m == nil {
		return
	}
	m.FatalFails.Add(1)
}

func (m *agentMetrics) queryTimeout() {
	if m == nil {
		return
	}
	m.QueryTimeouts.Add(1)
}

func (m *agentMetrics) hedgeFired() {
	if m == nil {
		return
	}
	m.HedgeFired.Add(1)
}

func (m *agentMetrics) streamOpened() {
	if m == nil {
		return
	}
	m.StreamsOpened.Add(1)
	m.StreamsActive.Add(1)
}

func (m *agentMetrics) streamClosed() {
	if m == nil {
		return
	}
	m.StreamsActive.Add(-1)
}

func (m *agentMetrics) setWorkersActive(cur, ceiling int) {
	if m == nil {
		return
	}
	m.WorkersActive.Store(int64(cur))
	m.WorkersCeiling.Store(int64(ceiling))
}

// rttSnapshot returns (srtt, variation) of the resolver's RTT estimator.
type rttSnapshot func() (time.Duration, time.Duration)

func (m *agentMetrics) Handler(rtt rttSnapshot) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		counter := func(name, help string, v int64) {
			fmt.Fprintf(w, "# HELP gdns2tcp_agent_%s %s\n# TYPE gdns2tcp_agent_%s counter\ngdns2tcp_agent_%s %d\n", name, help, name, name, v)
		}
		gauge := func(name, help string, v float64) {
			fmt.Fprintf(w, "# HELP gdns2tcp_agent_%s %s\n# TYPE gdns2tcp_agent_%s gauge\ngdns2tcp_agent_%s %g\n", name, help, name, name, v)
		}
		gauge("uptime_seconds", "Client-proxy uptime in seconds.", time.Since(m.started).Seconds())
		counter("axchg_rounds_total", "Successful axchg rounds (one awrite chunk + one aread pull each).", m.Rounds.Load())
		counter("axchg_bytes_up_total", "Plaintext bytes handed to awrite (operator->agent).", m.RoundsBytesUp.Load())
		counter("axchg_bytes_down_total", "Plaintext bytes delivered to the local target from axchg reads (exactly-once).", m.RoundsBytesDown.Load())
		counter("axchg_bytes_down_wire_total", "Plaintext bytes received in axchg read payloads (duplicates included).", m.WireBytesDown.Load())
		counter("axchg_down_dup_chunks_total", "Read payloads repeating an already-received seq (dropped by the reorder buffer).", m.DownDupChunks.Load())
		counter("axchg_transport_fails_total", "Transient axchg failures retried within transport patience (lossy DNS).", m.TransportFails.Load())
		counter("axchg_fatal_fails_total", "Axchg failures that tore the tunnel down (terminal server states).", m.FatalFails.Load())
		counter("extra_uplink_bundle_acks_total", "Write runs acked on the ADDITIONAL-section uplink (C1).", m.ExtraUplinkBundleAcks.Load())
		counter("extra_uplink_fallbacks_total", "Tunnels that silently fell back to classic QNAME chunks (C1).", m.ExtraUplinkFallbacks.Load())
		counter("polls_empty_total", "ReadEmpty axchg rounds: idle polls that moved no bytes.", m.PollsEmpty.Load())
		counter("query_timeouts_total", "Resolver attempts that burned their full query budget.", m.QueryTimeouts.Load())
		counter("hedge_fired_total", "Duplicate queries launched by hedging (A1).", m.HedgeFired.Load())
		gauge("streams_active", "Reverse tunnels currently open.", float64(m.StreamsActive.Load()))
		counter("streams_opened_total", "Reverse tunnels opened since start.", m.StreamsOpened.Load())
		gauge("workers_active", "A2 tuner: worker goroutines currently carrying rounds.", float64(m.WorkersActive.Load()))
		gauge("workers_ceiling", "A2 tuner: current fan-out ceiling.", float64(m.WorkersCeiling.Load()))
		if rtt != nil {
			srtt, variation := rtt()
			gauge("rtt_srtt_ms", "Smoothed DNS round-trip estimate (ms).", float64(srtt)/float64(time.Millisecond))
			gauge("rtt_var_ms", "DNS round-trip variation estimate (ms).", float64(variation)/float64(time.Millisecond))
			gauge("rto_ms", "Current per-attempt query timeout derived from the RTT estimator (ms).", float64(srtt+4*variation)/float64(time.Millisecond))
		}
	})
}
