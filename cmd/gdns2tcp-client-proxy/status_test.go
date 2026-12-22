package main

import (
	"strings"
	"sync/atomic"
	"testing"
)

// TestStatusSnapshotReportsExtraUplinkState is the D1 smoke for the C1
// uplink field: a SIGUSR1 status slice must show how the extra channel is
// doing — bundled runs acknowledged vs. silent downgrades — so a live run
// (or a VPS A/B) can tell "bundles riding" from "everything fell back"
// without grepping logs.
func TestStatusSnapshotReportsExtraUplinkState(t *testing.T) {
	cfg := &config{
		domain:       "files.example.com",
		maxConn:      8,
		protocolMode: &atomic.Int32{},
		metrics:      newAgentMetrics(),
	}
	m := cfg.metrics
	m.extraUplinkBundleAck()
	m.extraUplinkBundleAck()
	m.extraUplinkBundleAck()
	m.extraUplinkFallback()

	s := statusSnapshot(cfg, &dnsSelection{server: "127.0.0.1:53", source: dnsSelectionExplicit})
	if !strings.Contains(s, "extra_uplink=bundle_acks:3 fallbacks:1") {
		t.Fatalf("snapshot missing the extra-uplink state:\n%s", s)
	}

	// Quiet channel: both counters still render (a live A/B needs the zeros
	// visible to tell "idle" from "not implemented").
	cfg2 := &config{domain: "files.example.com", maxConn: 1, protocolMode: &atomic.Int32{}, metrics: newAgentMetrics()}
	if s := statusSnapshot(cfg2, nil); !strings.Contains(s, "extra_uplink=bundle_acks:0 fallbacks:0") {
		t.Fatalf("snapshot missing zeroed extra-uplink state:\n%s", s)
	}

	// No metrics at all: the snapshot still renders the header line.
	cfg3 := &config{domain: "files.example.com", protocolMode: &atomic.Int32{}}
	if s := statusSnapshot(cfg3, nil); !strings.Contains(s, "gdns2tcp-agent") {
		t.Fatalf("snapshot without metrics is malformed:\n%s", s)
	}
}
