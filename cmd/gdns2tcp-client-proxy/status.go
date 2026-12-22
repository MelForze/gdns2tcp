package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// statusSnapshot renders the D1 "what is happening right now" slice the status
// dumper prints on SIGUSR1: identity (pid/domain), which DNS path was chosen
// and why (explicit -ds vs auto discovery vs system fallback), the currently
// pinned protocol version, and the live axchg counters. Pure function of the
// values it is handed -- no locking, no effect on the tunnel itself.
func statusSnapshot(cfg *config, sel *dnsSelection) string {
	src := "system"
	dnsServer := ""
	if sel != nil {
		switch sel.source {
		case dnsSelectionExplicit:
			src = "explicit"
		case dnsSelectionDelegation:
			src = "delegation"
		case dnsSelectionSystem:
			src = "system"
		}
		dnsServer = sel.server
	}
	proto := "auto"
	if cfg.protocolMode != nil {
		switch cfg.protocolMode.Load() {
		case agentProtocolV5:
			proto = "v5"
		case agentProtocolV4:
			proto = "v4"
		case agentProtocolV3:
			proto = "v3"
		case agentProtocolV2:
			proto = "v2"
		case agentProtocolLegacy:
			proto = "legacy"
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s [gdns2tcp-agent] pid=%d domain=%s dns=%s(%s) proto=%s\n",
		time.Now().UTC().Format(time.RFC3339Nano), os.Getpid(), cfg.domain, dnsServer, src, proto)
	if cfg.metrics != nil {
		m := cfg.metrics
		fmt.Fprintf(&sb, "  tunnels=%d/%d workers=%d/%d rounds=%d bytes_up=%d bytes_down=%d wire_down=%d dup_down=%d transport_retried=%d fatal=%d query_timeouts=%d hedge=%d polls_empty=%d streams_opened=%d uptime=%s\n",
			m.StreamsActive.Load(), cfg.maxConn,
			m.WorkersActive.Load(), m.WorkersCeiling.Load(),
			m.Rounds.Load(), m.RoundsBytesUp.Load(), m.RoundsBytesDown.Load(),
			m.WireBytesDown.Load(), m.DownDupChunks.Load(),
			m.TransportFails.Load(), m.FatalFails.Load(), m.QueryTimeouts.Load(),
			m.HedgeFired.Load(), m.PollsEmpty.Load(), m.StreamsOpened.Load(),
			time.Since(m.started).Round(time.Second).String())
		// C1 uplink state: bundled runs acked vs. silent downgrades. On a
		// preserved channel acks climb and fallbacks stays 0; both counters
		// frozen at 0 means the uplink is idle (no writes worth bundling).
		fmt.Fprintf(&sb, "  extra_uplink=bundle_acks:%d fallbacks:%d\n",
			m.ExtraUplinkBundleAcks.Load(), m.ExtraUplinkFallbacks.Load())
	}
	return sb.String()
}
