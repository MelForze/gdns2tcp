package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A3: the /metrics endpoint must expose the counters an operator needs to
// tell "slow line" from "stuck tunnel" without grepping log lines.
//
// O3 semantics: axchg_bytes_down_total counts bytes DELIVERED to the local
// target (exactly-once; advanced after the target write), while
// axchg_bytes_down_wire_total counts every read payload received — the gap
// between them is the duplicate re-pull volume.
func TestAgentMetricsEndpoint(t *testing.T) {
	m := newAgentMetrics()
	m.round(exchangeResult{readData: []byte("down"), readEmpty: true}, 32)
	m.round(exchangeResult{}, 0)
	m.deliveredDown(3)
	m.deliveredDown(1)
	m.downDuplicateChunk()
	m.transportFail()
	m.fatalFail()
	m.queryTimeout()
	m.hedgeFired()
	m.streamOpened()

	srtt := 40 * time.Millisecond
	rttvar := 5 * time.Millisecond
	h := m.Handler(func() (time.Duration, time.Duration) { return srtt, rttvar })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()

	for _, want := range []string{
		"gdns2tcp_agent_axchg_rounds_total 2",
		"gdns2tcp_agent_axchg_bytes_up_total 32",
		"gdns2tcp_agent_axchg_bytes_down_total 4",
		"gdns2tcp_agent_axchg_bytes_down_wire_total 4",
		"gdns2tcp_agent_axchg_down_dup_chunks_total 1",
		"gdns2tcp_agent_axchg_transport_fails_total 1",
		"gdns2tcp_agent_axchg_fatal_fails_total 1",
		"gdns2tcp_agent_query_timeouts_total 1",
		"gdns2tcp_agent_hedge_fired_total 1",
		"gdns2tcp_agent_polls_empty_total 1",
		"gdns2tcp_agent_streams_opened_total 1",
		"gdns2tcp_agent_streams_active 1",
		"gdns2tcp_agent_rtt_srtt_ms 40",
		"gdns2tcp_agent_rtt_var_ms 5",
		"gdns2tcp_agent_rto_ms 60",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\n%s", want, body)
		}
	}
	m.streamClosed()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "gdns2tcp_agent_streams_active 0") {
		t.Fatalf("stream close not reflected:\n%s", rec.Body.String())
	}
}

// TestAgentMetricsDownIsDeliveryNotReceipt pins the O3 counter contract: a
// read payload that never reaches the target (duplicate dropped by the seq
// reorder, round counted, write not done yet) must not move the down
// counter; only deliveredDown may.
func TestAgentMetricsDownIsDeliveryNotReceipt(t *testing.T) {
	m := newAgentMetrics()
	dup := exchangeResult{readData: []byte("1234567890"), readSeq: 7}
	m.round(dup, 0)
	if got := m.RoundsBytesDown.Load(); got != 0 {
		t.Fatalf("down counter moved on receipt alone: %d", got)
	}
	if got := m.WireBytesDown.Load(); got != 10 {
		t.Fatalf("wire counter=%d, want 10", got)
	}
	m.downDuplicateChunk()
	m.deliveredDown(10)
	if got := m.RoundsBytesDown.Load(); got != 10 {
		t.Fatalf("down counter after delivery=%d, want 10", got)
	}
}

// A zero-value config carries no metrics object; hot paths must stay safe.
func TestAgentMetricsNilSafe(t *testing.T) {
	var m *agentMetrics
	m.round(exchangeResult{}, 7)
	m.deliveredDown(3)
	m.downDuplicateChunk()
	m.transportFail()
	m.fatalFail()
	m.queryTimeout()
	m.hedgeFired()
	m.streamOpened()
	m.streamClosed()
}
