// Command gdns2tcp-client-proxy is the agent that runs inside a target
// network. It long-polls the gdns2tcp server's apoll endpoint for new tunnel
// requests, dials the requested host:port locally, and bridges bytes back to
// the operator through aread/awrite. The operator never talks DNS — they hit
// the server's SOCKS5/TCP listener on port 9050 directly.
package main

import (
	"context"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gdns2tcp/internal/clihelp"
	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

const defaultDNSPort = "53"

// proxyDisabledResponse mirrors the server's apoll reply when the tunnel
// endpoints are compiled out (-allow-proxy off). It is a deterministic
// server configuration, so the agent must not poll it like a transient
// error.
const proxyDisabledResponse = "Proxy is disabled."

// errProxyDisabled is the typed sentinel for that reply: the main poll
// loop matches it with errors.Is to log once and retry on a slow cadence
// instead of flooding stderr at poll-max (~5 lines/sec) forever.
var errProxyDisabled = errors.New("proxy is disabled on the server; start gdns2tcp with -allow-proxy")

// proxyDisabledRetry is the slow retry cadence for the disabled-proxy
// state. Polling faster cannot help — only a server restart with
// -allow-proxy can — so 5s keeps the agent responsive to a restart
// without meaningful load.
const proxyDisabledRetry = 5 * time.Second

const (
	agentProtocolUnknown int32 = iota
	agentProtocolLegacy
	agentProtocolV2
	agentProtocolV3
	agentProtocolV4 // compact wire: slot alias registered at the aopen handshake
	agentProtocolV5 // + adict transport for per-stream dictionaries (A5)
)

type config struct {
	// domain is the canonical DNS domain — the one baked into HMAC
	// signatures. For single-domain configs it also equals the QNAME
	// suffix. For sharded configs it's the first entry of shardDomains.
	domain string
	// shardDomains is the full accepted set (canonical first). QNAMEs
	// rotate through this list round-robin so per-domain resolver
	// rate-limits accumulate rather than serialize on one zone.
	shardDomains []string
	// shardAuthDomains is protocol.AuthDomain(shardDomains[i]) precomputed
	// once at parseFlags time — the shape JoinNameFast wants as suffix.
	shardAuthDomains []string
	// shardLongest is the longest domain in shardDomains — used for the
	// worst-case budget in maxAxchgWritePlaintextBytes so no shard can
	// overflow the 253-char QNAME limit.
	shardLongest string
	// shardRotor drives round-robin selection from apoll/aclose (which
	// don't have a natural per-worker index). axchg workers hold their
	// own local counter for cheaper contention-free rotation.
	shardRotor *atomic.Uint64
	domainErr  error
	protoErr   error // invalid -agent-proto value
	// zstdStreamDict enables the A5 per-stream dictionary: the agent trains
	// a raw-content dictionary on the stream warmup, ships it via adict and
	// switches its writer to 0x03 frames once the server acks (see
	// stream_dict.go).
	zstdStreamDict bool
	// protocolMode is shared by config copies. Version negotiation only
	// downgrades after the old server explicitly rejects the v3/v2 marker;
	// timeouts and other transport errors leave negotiation unchanged.
	protocolMode *atomic.Int32

	pass          string
	dnsServer     string
	dnsPort       string
	tcp           bool
	udpOnly       bool
	pollMin       time.Duration
	pollMax       time.Duration
	maxConn       int
	retries       int
	retriesSet    bool
	targetTimeout time.Duration
	// extraUplink enables the C1 ADDITIONAL-section bundle presentation for
	// write runs (probe -> use -> silent fallback). false forces classic QNAME
	// chunks only — same sealed bytes, one fewer moving part on routes that
	// strip the ADDITIONAL section (the BUG-7 fallback-cost knob/kill-switch).
	extraUplink bool
	// transportPatienceOverride forces the per-worker transport patience
	// budget (tuning.transportPatience) instead of the DNS-path profile's
	// value. Zero keeps the profile default. Diagnostic/test knob only —
	// it lets resilience tests force a patience expiry mid-transfer without
	// waiting out the production 30-60s budgets.
	transportPatienceOverride time.Duration
	// axchgWorkers overrides the DNS-path tuning profile's worker fan-out
	// (0 = auto). Bulk throughput ≈ workers × bytes-per-query / RTT — the
	// QNAME budget caps one axchg write at ~85-100 plaintext bytes — so a
	// slow or lossy intermediate resolver wants MORE in-flight rounds, not
	// fewer. Interactive setups behind rate-limiting resolvers can lower it.
	axchgWorkers int
	// dnsServer2/dnsPort2 is the optional hedge target (-ds2/-dp2): a slow
	// query first gets one duplicate there before the primary attempt's
	// deadline, and the first validated answer wins. Empty repeats the
	// duplicate against the primary server (hedging against random loss).
	dnsServer2 string
	dnsPort2   string
	// tcpPoolSize overrides the TCP-DNS socket fan-out (0 = auto: tracks the
	// axchg worker count, capped at tcpPoolConns). More sockets spread
	// concurrent exchanges over independent TCP streams so one retransmit
	// stall cannot co-queue the whole worker fan-out.
	tcpPoolSize int
	// idlePace (B4) throttles pure-read poll rounds after a transport
	// failure: an idle round after a loss jumps straight to the poll ceiling
	// instead of ramping from pollMin, so low-value polls neither add qps
	// nor raise their own loss odds on a path that just stalled. Write jobs
	// still interrupt any pacing immediately. Disable for A/B comparison.
	idlePace bool
	// metricsAddr (-metrics-addr) serves Prometheus counters over HTTP when
	// set (A3): rounds, bytes up/down, retry classes, RTO gauges, streams.
	metricsAddr string
	// metrics collects the counters. Nil in unit tests — every method is
	// nil-safe so hot paths can increment unconditionally.
	metrics *agentMetrics

	// TIER F — reverse SOCKS-tunnel (reverse port-forward). Each forward is a
	// LAN-facing listener whose accepted conns ride the DNS tunnel to the
	// server, which dials target in its own network — the inverse of SOCKS.
	reverseForwards []reverseForward
	// reverseAllow optionally pins the source IPs/CIDRs permitted to connect
	// to the LAN-facing listeners (-reverse-allow-cidr). Empty = unfiltered
	// (safe by default because a bare LPORT binds loopback only).
	reverseAllow []*net.IPNet
	// reverseErr captures -reverse-listen/-reverse-target/-reverse-allow-cidr
	// parse failures so runAgentWithContext can fail loudly at startup.
	reverseErr error
	// reverseQueue (O4) bounds the per-listener accept wait queue: when the
	// shared -max-conn budget is saturated, up to this many LAN conns wait
	// (in arrival order, holding no live slots) for a slot before the polite
	// refusal. 0 disables queueing — TIER F behaviour: refuse instantly at
	// the limit. Queued conns never sit in an unbounded backlog.
	reverseQueue int
	// reverseQueueWait bounds one conn's wait in -reverse-queue before the
	// polite refusal (close + stderr). 0 disables queueing together with
	// reverseQueue.
	reverseQueueWait time.Duration

	// Populated by the startup probe. A direct authoritative server can
	// sustain the full worker fan-out; a recursive resolver needs a
	// conservative profile to avoid rate limits and transient SERVFAILs.
	dnsPathKnown     bool
	dnsAuthoritative bool

	// queryScheduler grants one attempt per connection in round-robin order.
	// querySem is retained for older test fixtures; production uses the scheduler.
	querySem       chan struct{}
	queryScheduler *fairQueryScheduler
}

// longestBudgetDomain returns the domain the QNAME-length budget must
// assume worst-case — parseFlags precomputes shardLongest, but test
// fixtures build config{} directly, so fall back to cfg.domain there.
func (c config) longestBudgetDomain() string {
	if c.shardLongest != "" {
		return c.shardLongest
	}
	return c.domain
}

// pickShardAuthDomain returns the next shard suffix for a non-worker
// caller (apoll/aclose) by round-robining shardRotor. Single-domain
// configs skip the atomic and just return the sole entry. Configs
// constructed without parseFlags (test fixtures) fall back to computing
// AuthDomain from cfg.domain directly.
func (c config) pickShardAuthDomain() string {
	if len(c.shardAuthDomains) == 0 {
		return protocol.AuthDomain(c.domain)
	}
	if len(c.shardAuthDomains) == 1 || c.shardRotor == nil {
		return c.shardAuthDomains[0]
	}
	idx := (c.shardRotor.Add(1) - 1) % uint64(len(c.shardAuthDomains))
	return c.shardAuthDomains[idx]
}

func (c config) retryShardAuthDomains() []string {
	domains := c.shardAuthDomains
	if len(domains) == 0 {
		return []string{protocol.AuthDomain(c.domain)}
	}
	if len(domains) == 1 || c.shardRotor == nil {
		return domains[:1]
	}
	start := int((c.shardRotor.Add(1) - 1) % uint64(len(domains)))
	ordered := make([]string, len(domains))
	for i := range ordered {
		ordered[i] = domains[(start+i)%len(domains)]
	}
	return ordered
}

func (c config) retryShardAuthDomain(first string, attempt int) string {
	domains := c.shardAuthDomains
	if len(domains) == 0 {
		return protocol.AuthDomain(c.domain)
	}
	if len(domains) == 1 {
		return domains[0]
	}
	start := 0
	for i, domain := range domains {
		if domain == first {
			start = i
			break
		}
	}
	return domains[(start+attempt)%len(domains)]
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWithContext(ctx)
}

func runWithContext(ctx context.Context) error {
	cfg := parseFlags()
	return runAgentWithContext(ctx, cfg)
}

func runAgentWithContext(ctx context.Context, cfg config) error {
	if cfg.protocolMode == nil {
		cfg.protocolMode = &atomic.Int32{}
	}
	if cfg.udpOnly && cfg.tcp {
		return errors.New("-udp-only and -tcp are incompatible")
	}
	if cfg.protoErr != nil {
		return cfg.protoErr
	}
	if cfg.reverseErr != nil {
		return cfg.reverseErr
	}
	if cfg.domainErr != nil {
		return cfg.domainErr
	}
	if cfg.domain == "" {
		return errors.New("domain is required")
	}
	if cfg.pass == "" {
		return errors.New("password is required")
	}
	selection, err := selectDNSPath(ctx, cfg, discoverAuthoritativeDNS, systemResolverAddress)
	if err != nil {
		return err
	}
	cfg.dnsServer = selection.server
	if selection.tcpRequired && canAutoPromoteToTCP(cfg.tcp, cfg.udpOnly) {
		cfg.tcp = true
		fmt.Printf("authoritative DNS %s:%s requires TCP; promoting tunnel DNS transport to TCP\n", cfg.dnsServer, cfg.dnsPort)
	}
	if selection.source == dnsSelectionDelegation {
		fmt.Printf("discovered authoritative DNS %s:%s via delegation %s -> %s\n", cfg.dnsServer, cfg.dnsPort, selection.parent, selection.nameServer)
	}
	cfg.metrics = newAgentMetrics()
	resolver := newTxtResolver(cfg)
	defer func() { resolver.close() }()

	authoritative, probeErr := probeConfiguredDomains(cfg, resolver)
	if canAutoPromoteToTCP(cfg.tcp, cfg.udpOnly) && errors.Is(probeErr, errDNSResponseTruncated) {
		resolver.close()
		cfg.tcp = true
		resolver = newTxtResolver(cfg)
		fmt.Printf("DNS probe for %s was truncated over UDP; promoting tunnel DNS transport to TCP\n", cfg.domain)
		authoritative, probeErr = probeConfiguredDomains(cfg, resolver)
	}
	cfg.dnsPathKnown = true
	// D1: SIGUSR1 dumps a compact state slice to stderr (DNS path, protocol,
	// live counters) so a live run can be inspected without restarting or
	// grepping logs. It never touches the tunnel itself.
	startStatusDump(ctx, &cfg, &selection)
	// Pre-dial the TCP-DNS fan-out in the background so the first tunnel
	// rounds don't pay N sequential socket dials (B2). Best-effort: probes
	// above already exercised one socket, and lazy dialing still covers any
	// socket that fails to warm.
	if resolver.tcpPool != nil {
		resolver.tcpPool.warm(3 * time.Second)
	}
	if resolver.hedgeTCPPool != nil {
		resolver.hedgeTCPPool.warm(3 * time.Second)
	}
	if metricsAddr := strings.TrimSpace(cfg.metricsAddr); metricsAddr != "" {
		mh := cfg.metrics.Handler(resolver.rtt.snapshot)
		go func() {
			fmt.Printf("agent metrics listening on http://%s/metrics\n", metricsAddr)
			if err := http.ListenAndServe(metricsAddr, mh); err != nil {
				fmt.Fprintf(os.Stderr, "metrics endpoint exited: %v\n", err)
			}
		}()
	}
	// A recursive fallback always keeps conservative tuning. Some forwarding
	// caches incorrectly relay AA from an upstream response, which must not
	// make a system resolver look like a direct authoritative connection.
	cfg.dnsAuthoritative = dnsPathIsAuthoritative(selection.source, authoritative, probeErr)
	if cfg.dnsAuthoritative {
		fmt.Printf("using direct authoritative DNS server %s:%s for %s\n", cfg.dnsServer, cfg.dnsPort, cfg.domain)
	} else {
		// Three quick SERVFAIL replies from a busy recursive resolver used to
		// tear down an otherwise healthy TCP tunnel in under a second. Keep a
		// user-supplied retry count intact, but use a safer automatic default.
		if !cfg.retriesSet && cfg.retries < 5 {
			cfg.retries = 5
			resolver.retries = cfg.retries
		}
		if selection.source == dnsSelectionSystem && selection.discoveryErr != nil {
			fmt.Fprintf(os.Stderr, "warning: authoritative DNS discovery failed: %v; using recursive DNS %s:%s with conservative resolver mode (%d retries). For reliable high-volume tunnels, pass -ds with the gdns2tcp server IP.\n", selection.discoveryErr, cfg.dnsServer, cfg.dnsPort, cfg.retries)
		} else {
			fmt.Fprintf(os.Stderr, "warning: DNS server %s:%s is not authoritative for %s; using conservative resolver mode (%d retries). For reliable high-volume tunnels, pass -ds with the gdns2tcp server IP.\n", cfg.dnsServer, cfg.dnsPort, cfg.domain, cfg.retries)
		}
		if probeErr != nil {
			fmt.Fprintf(os.Stderr, "warning: authoritative DNS probe failed: %v\n", probeErr)
		}
	}
	cfg.queryScheduler = newFairQueryScheduler(tuningForCfg(cfg).workers)

	var apollDisabledOnce sync.Once
	var live atomic.Int64
	var tunnelWG sync.WaitGroup
	// TIER F: reverse listeners share the live/maxConn budget with SOCKS
	// tunnels and stop with the agent. They are bound before the poll loop
	// starts so a failed bind aborts startup loudly instead of leaving a
	// half-configured forward set that never accepts.
	var reverseStop func()
	if len(cfg.reverseForwards) > 0 {
		stop, addrs, err := startReverseListeners(ctx, cfg, resolver, cfg.reverseForwards, cfg.reverseAllow, &live, &tunnelWG)
		if err != nil {
			return err
		}
		reverseStop = stop
		for i, fwd := range cfg.reverseForwards {
			fmt.Printf("reverse listen %s -> server-side %s\n", addrs[i], fwd.target)
		}
	}
	fmt.Printf("polling %s for tunnel requests (max %d concurrent)\n", cfg.domain, cfg.maxConn)
	delay := cfg.pollMin
	for {
		select {
		case <-ctx.Done():
			if reverseStop != nil {
				reverseStop()
			}
			resolver.close()
			tunnelWG.Wait()
			return nil
		default:
		}
		if int(live.Load()) >= cfg.maxConn {
			if !sleepContext(ctx, cfg.pollMax) {
				continue
			}
			continue
		}
		cid, target, pollID, v2, err := agentPollVersioned(cfg, resolver)
		if err != nil {
			if errors.Is(err, errProxyDisabled) {
				// Deterministic server configuration: polling faster cannot
				// help. Log once and retry on the slow cadence so a
				// misconfigured agent does not flood stderr forever.
				apollDisabledOnce.Do(func() {
					fmt.Fprintf(os.Stderr, "apoll: %v; retrying every %v\n", err, proxyDisabledRetry)
				})
				if !sleepContext(ctx, proxyDisabledRetry) {
					continue
				}
				continue
			}
			fmt.Fprintf(os.Stderr, "apoll: %v\n", err)
			if !sleepContext(ctx, cfg.pollMax) {
				continue
			}
			continue
		}
		if cid == "" {
			if !sleepContext(ctx, delay) {
				continue
			}
			delay *= 2
			if delay > cfg.pollMax {
				delay = cfg.pollMax
			}
			continue
		}
		delay = cfg.pollMin
		// O5: the reverse listeners grant slots from the same -max-conn
		// budget (their queue grants via tryAcquireSlot), so the Load() check
		// at the top of this loop can be stale by the time a poll returns an
		// offer. Grab the slot with the same CAS primitive instead of a blind
		// Add(1) so -max-conn stays a hard ceiling rather than admitting one
		// extra tunnel on the rare race. On refusal, tell the server through
		// the regular aopen "refused" path (the exact shape of a target dial
		// failure) so it releases the lease promptly instead of waiting out
		// the full lease TTL as if we had crashed.
		if !tryAcquireSlot(&live, cfg.maxConn) {
			go func(cid, pollID string, v2 bool) {
				_, _ = confirmAgentOpen(cfg, resolver, cid, pollID, "refused", v2)
			}(cid, pollID, v2)
			continue
		}
		tunnelWG.Add(1)
		go func(cid, target, pollID string, v2 bool) {
			defer tunnelWG.Done()
			defer live.Add(-1)
			handleTunnelContext(ctx, cfg, resolver, cid, target, pollID, v2)
		}(cid, target, pollID, v2)
	}
}

// paceIdlePollDelay computes the next poll interval after a pure-read idle
// round. Without a loss signal it doubles up to pollMax (the historical
// ramp). With lossBackedOff — this round's exchange needed transport backoff
// — and idlePace enabled (B4), it leaps straight to pollMax: on a path that
// just dropped or stalled a query, low-value idle polls only add qps and
// their own loss odds, while write jobs bypass pacing entirely (they wake
// the worker's sleep regardless).
func paceIdlePollDelay(delay, pollMax time.Duration, lossBackedOff, idlePace bool) time.Duration {
	if lossBackedOff && idlePace {
		return pollMax
	}
	delay *= 2
	if delay > pollMax {
		delay = pollMax
	}
	return delay
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func parseFlags() config {
	cfg := config{protocolMode: &atomic.Int32{}}
	installUsage()
	flag.StringVar(&cfg.domain, "domain", "", "authoritative gdns2tcp domain. Accepts a single name or CSV list (a.com,b.com,c.com) — the first is used as the canonical HMAC domain, all are rotated round-robin as QNAME suffixes to spread load across resolver per-zone rate-limits.")
	flag.StringVar(&cfg.domain, "d", "", "short alias for -domain")
	flag.StringVar(&cfg.pass, "password", "", "shared encryption secret (must match server's -password)")
	flag.StringVar(&cfg.pass, "p", "", "short alias for -password")
	flag.StringVar(&cfg.pass, "pass", "", "deprecated alias for -password")
	flag.StringVar(&cfg.dnsServer, "dns-server", "", "DNS server address; empty discovers the delegated authoritative server and falls back to the system resolver")
	flag.StringVar(&cfg.dnsServer, "ds", "", "short alias for -dns-server")
	flag.StringVar(&cfg.dnsPort, "dns-port", defaultDNSPort, "DNS server port; defaults to 53")
	flag.StringVar(&cfg.dnsPort, "dp", defaultDNSPort, "short alias for -dns-port")
	flag.BoolVar(&cfg.tcp, "tcp", false, "use TCP instead of UDP for DNS queries")
	flag.BoolVar(&cfg.udpOnly, "udp-only", false, "use UDP only; never promote tunnel DNS to TCP")
	flag.DurationVar(&cfg.pollMin, "poll-min", 20*time.Millisecond, "minimum apoll/aread interval when active")
	flag.DurationVar(&cfg.pollMax, "poll-max", 200*time.Millisecond, "maximum apoll/aread interval after consecutive idle responses")
	flag.IntVar(&cfg.maxConn, "max-conn", 32, "maximum concurrent local tunnels (1-512)")
	flag.IntVar(&cfg.retries, "retries", 3, "DNS query attempts before failing")
	flag.DurationVar(&cfg.targetTimeout, "target-dial-timeout", 1*time.Second, "TCP dial timeout when the agent connects to the host the operator's SOCKS5 CONNECT asks for. Lower values speed up port-scan workloads through the tunnel (filtered ports release their cid sooner); raise if you legitimately tunnel to slow upstreams")
	flag.IntVar(&cfg.axchgWorkers, "axchg-workers", 0, "per-tunnel axchg worker fan-out override (0 = auto from the DNS-path profile, 1-512). Bulk throughput scales with in-flight rounds; raise this behind slow/lossy intermediate resolvers, lower it behind rate-limiting ones")
	flag.StringVar(&cfg.dnsServer2, "dns-server-2", "", "optional hedge DNS server: slow queries duplicate here before the primary deadline and the first valid answer wins (default: repeat against -dns-server)")
	flag.StringVar(&cfg.dnsServer2, "ds2", "", "short alias for -dns-server-2")
	flag.StringVar(&cfg.dnsPort2, "dns-port-2", "", "hedge DNS server port; defaults to -dns-port")
	flag.StringVar(&cfg.dnsPort2, "dp2", "", "short alias for -dns-port-2")
	flag.IntVar(&cfg.tcpPoolSize, "tcp-pool", 0, "TCP-DNS socket fan-out per resolver (0 = auto default 32; 2-128). Raise it when concurrent exchanges co-queue behind TCP retransmits on lossy paths")
	flag.BoolVar(&cfg.extraUplink, "extra-uplink", true, "C1: let write runs use the ADDITIONAL bundle presentation (probe -> use -> silent fallback). Set false to force classic QNAME chunks only; the byte stream is identical either way")
	flag.BoolVar(&cfg.idlePace, "idle-pace", true, "after a transport failure, pace idle read-only polls at the poll ceiling instead of ramping from poll-min (write jobs always interrupt pacing)")
	flag.StringVar(&cfg.metricsAddr, "metrics-addr", "", "if set, expose Prometheus agent metrics on this addr (e.g. 127.0.0.1:9154/metrics)")
	reverseListen := flag.String("reverse-listen", "", "TIER F: CSV of LAN-facing listen endpoints (LPORT or host:LPORT) whose connections are proxied through the DNS tunnel to the matching -reverse-target entry. A bare LPORT binds 127.0.0.1; exposing on the LAN requires an explicit host (e.g. 0.0.0.0:9001)")
	reverseTarget := flag.String("reverse-target", "", "TIER F: CSV of TARGET_HOST:TARGET_PORT endpoints the SERVER dials for the matching -reverse-listen entries (pairing is 1:1 by index)")
	reverseAllowSrc := flag.String("reverse-allow-cidr", "", "TIER F: CSV of source IPs/CIDRs allowed to connect to the -reverse-listen ports (e.g. 127.0.0.1,10.0.0.0/8); empty allows any source that can reach the bound address")
	flag.IntVar(&cfg.reverseQueue, "reverse-queue", 4, "TIER F: how many conns may wait for a -max-conn slot per -reverse-listen endpoint before being refused (0-64; 0 refuses instantly at the limit, the original TIER F behaviour)")
	flag.DurationVar(&cfg.reverseQueueWait, "reverse-queue-wait", 8*time.Second, "TIER F: how long a conn may wait in -reverse-queue for a free -max-conn slot before the polite refusal (0 refuses instantly)")
	zstdDict := flag.Bool("zstd-dict", false, "Emit shared-dictionary zstd frames (A4, flag 0x02) for compressible payloads. Enable ONLY after both this agent and its gdserver peer run dictionary-aware binaries — decoding is always safe, emission is what needs the coordinated switch")
	flag.BoolVar(&cfg.zstdStreamDict, "zstd-stream-dict", false, "Emit per-stream dictionary zstd frames (A5, flag 0x03): train a raw-content dictionary on the stream's first 128 KiB, ship it to the server via adict, and compress with it (2-3x chunk density on JSON/log/prose streams per the A5 spike; raw fallback on incompressible data). Requires a v5 gdserver peer (adict transport); older peers are detected at negotiation and this becomes a no-op. Implies -zstd-dict semantics for the affected streams")
	agentProto := flag.String("agent-proto", "auto", "reverse-proxy protocol negotiation (B5 compact wire): \"auto\" probes v4→v3→v2→legacy and pins the winner; \"v3\" pins the pre-B5 protocol (no slot labels) for same-binary A/B control runs")
	flag.Parse()
	applyEnvOverrides(flag.CommandLine)
	extraUplinkAllowed.Store(cfg.extraUplink)
	if *zstdDict {
		gproxy.EnableDictionaryCompression(true)
	}
	if cfg.zstdStreamDict {
		// A5 emission is a superset of A4: stream-dictionary frames imply
		// dictionary-frame emission entirely (0x02 on streams without a
		// dictionary, 0x03 with one).
		gproxy.EnableDictionaryCompression(true)
		fmt.Fprintf(os.Stderr, "WARNING: -zstd-stream-dict is enabled. This feature (A5, flag 0x03) has a known, not-yet-root-caused reliability defect under very high axchg concurrency (rare 'CRC check failed' on decode ~1 in ~30 large transfers at 512 workers; see UPGRADE.md/agent.md). Keep this OFF for production unless you accept that risk or are running a controlled diagnostic test.\n")
	}
	switch *agentProto {
	case "auto":
		// default ladder: protocolMode stays Unknown, agentPollVersioned
		// probes v4 first and pins what the server answers.
	case "v3":
		cfg.protocolMode.Store(agentProtocolV3)
	default:
		cfg.protoErr = fmt.Errorf("invalid -agent-proto %q (want auto|v3)", *agentProto)
	}
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "retries" {
			cfg.retriesSet = true
		}
	})

	cfg.domain, cfg.shardDomains, cfg.shardAuthDomains, cfg.shardLongest, cfg.domainErr = protocol.ParseDomainCSV(cfg.domain)
	cfg.shardRotor = new(atomic.Uint64)
	cfg.dnsPort = strings.TrimSpace(cfg.dnsPort)
	if cfg.dnsPort == "" {
		cfg.dnsPort = defaultDNSPort
	}
	cfg.dnsServer2 = strings.TrimSpace(cfg.dnsServer2)
	cfg.dnsPort2 = strings.TrimSpace(cfg.dnsPort2)
	if cfg.dnsPort2 == "" {
		cfg.dnsPort2 = cfg.dnsPort
	}
	if cfg.dnsServer2 == "" {
		cfg.dnsPort2 = ""
	}
	if cfg.maxConn < 1 {
		cfg.maxConn = 1
	}
	if cfg.maxConn > 512 {
		cfg.maxConn = 512
	}
	if cfg.reverseQueue < 0 {
		cfg.reverseQueue = 0
	}
	if cfg.reverseQueue > 64 {
		cfg.reverseQueue = 64
	}
	if cfg.reverseQueueWait < 0 {
		cfg.reverseQueueWait = 0
	}
	if cfg.retries < 1 {
		cfg.retries = 1
	}
	if cfg.axchgWorkers < 0 {
		cfg.axchgWorkers = 0
	}
	if cfg.axchgWorkers > 512 {
		cfg.axchgWorkers = 512
	}
	if cfg.pollMin <= 0 {
		cfg.pollMin = 20 * time.Millisecond
	}
	if cfg.pollMax <= 0 {
		cfg.pollMax = 200 * time.Millisecond
	}
	if cfg.pollMax < cfg.pollMin {
		cfg.pollMax = cfg.pollMin
	}
	if cfg.targetTimeout <= 0 {
		cfg.targetTimeout = 1 * time.Second
	}
	cfg.reverseForwards, cfg.reverseErr = parseReverseForwards(*reverseListen, *reverseTarget)
	if cfg.reverseErr == nil {
		var allow []*net.IPNet
		allow, cfg.reverseErr = parseCIDRList(*reverseAllowSrc)
		cfg.reverseAllow = allow
		if cfg.reverseErr == nil && len(cfg.reverseForwards) == 0 && len(allow) > 0 {
			cfg.reverseErr = errors.New("-reverse-allow-cidr is set but -reverse-listen is empty")
		}
	}
	return cfg
}

func installUsage() {
	program := filepath.Base(os.Args[0])
	flag.CommandLine.Usage = func() {
		clihelp.Print(flag.CommandLine.Output(), program,
			"-domain <zone> -password <secret> [options]",
			[]string{
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\"", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -dns-server 203.0.113.10 -tcp", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -max-conn 64 -target-dial-timeout 750ms", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -reverse-listen 9001 -reverse-target 10.0.0.5:22", program),
			},
			[]clihelp.Group{
				{
					Title: "Required",
					Flags: []clihelp.Flag{
						{Names: "-domain, -d <zone>", Description: "authoritative gdns2tcp zone; CSV enables shard fan-out, first zone is canonical"},
						{Names: "-password, -p <secret>", Description: "shared secret; must match the server"},
					},
				},
				{
					Title: "DNS transport",
					Flags: []clihelp.Flag{
						{Names: "-dns-server, -ds <ip>", Description: "explicit DNS server; empty auto-discovers the delegated authoritative server"},
						{Names: "-dns-port, -dp <port>", Description: "DNS server port (default " + defaultDNSPort + ")"},
						{Names: "-tcp", Description: "use TCP instead of UDP for DNS queries"},
						{Names: "-udp-only", Description: "use UDP only; incompatible with -tcp"},
						{Names: "-retries <n>", Description: "DNS query attempts before failing (default 3)"},
					},
				},
				{
					Title: "Tunnel capacity and target dialing",
					Flags: []clihelp.Flag{
						{Names: "-max-conn <n>", Description: "maximum concurrent local target connections, 1-512 (default 32)"},
						{Names: "-axchg-workers <n>", Description: "axchg worker fan-out override, 1-512 (default 0 = auto from DNS-path profile)"},
						{Names: "-target-dial-timeout <duration>", Description: "TCP dial timeout for target host:port requested through SOCKS (default 1s)"},
					},
				},
				{
					Title: "Polling cadence",
					Flags: []clihelp.Flag{
						{Names: "-poll-min <duration>", Description: "minimum apoll/aread interval while active (default 20ms)"},
						{Names: "-poll-max <duration>", Description: "maximum apoll/aread interval after idle responses (default 200ms)"},
					},
				},
				{
					Title: "Reverse port-forward (TIER F)",
					Flags: []clihelp.Flag{
						{Names: "-reverse-listen <LPORT[:host]>", Description: "CSV of listeners on THIS side; accepted conns are proxied through the tunnel to -reverse-target (bare LPORT binds 127.0.0.1 only)"},
						{Names: "-reverse-target <host:port>", Description: "CSV of targets the SERVER dials, paired 1:1 with -reverse-listen by index"},
						{Names: "-reverse-allow-cidr <ip/cidr,…>", Description: "only these sources may use the reverse listeners (default: any that reach the bound address)"},
						{Names: "-reverse-queue <n>", Description: "LAN conns that may wait for a free -max-conn slot per listener before refusal (default 4; 0 = refuse instantly)"},
						{Names: "-reverse-queue-wait <duration>", Description: "max wait in the -reverse-queue before the polite refusal (default 8s)"},
					},
				},
				{
					Title: "Deprecated aliases",
					Flags: []clihelp.Flag{
						{Names: "-pass <secret>", Description: "alias for -password"},
					},
				},
			},
			[]string{
				"Run this on the target side; the operator connects to the server's SOCKS listener.",
				"Reverse port-forward flips the direction: LAN hosts connect to -reverse-listen here, and the server dials -reverse-target on its side (rconnect).",
				"Without -ds, system DNS bootstraps delegation discovery; tunnel traffic goes direct unless recursive fallback is required.",
				"Recursive fallback uses unique nonce-bearing QNAMEs so intermediate DNS caches cannot replay stale tunnel state.",
				"Go's flag parser accepts both -flag and --flag forms.",
			},
		)
	}
}

func probeConfiguredDomains(cfg config, resolver *txtResolver) (bool, error) {
	domains := cfg.shardDomains
	if len(domains) == 0 {
		domains = []string{cfg.domain}
	}
	for _, domain := range domains {
		probeName, err := newAuthoritativeProbeName(domain)
		if err != nil {
			return false, err
		}
		authoritative, err := resolver.probeAuthoritative(probeName)
		if err != nil {
			return false, fmt.Errorf("%s: %w", domain, err)
		}
		if !authoritative {
			return false, nil
		}
	}
	return true, nil
}

func dnsPathIsAuthoritative(source dnsSelectionSource, probeAuthoritative bool, probeErr error) bool {
	return source != dnsSelectionSystem && probeErr == nil && probeAuthoritative
}

// --- Tunnel handling -------------------------------------------------------

// axchgLogWriter receives the tunnel worker's operator-visible status lines
// (partial resets, fatal teardowns, ...). It defaults to os.Stderr; the
// resilience tests redirect it so they can assert on the partial-reset report
// without racing os.Stderr swaps against in-flight worker goroutines.
// axchgLogMu guards axchgLogWriter: the resilience tests swap the sink while
// worker goroutines may still be logging, so the indirection must itself be
// race-free under the -race gate.
var axchgLogMu sync.Mutex

var axchgLogWriter io.Writer = os.Stderr

// axchgLogf prints one status line to the axchg log sink (os.Stderr by
// default).
func axchgLogf(format string, args ...any) {
	axchgLogMu.Lock()
	defer axchgLogMu.Unlock()
	fmt.Fprintf(axchgLogWriter, format, args...)
}

// setAxchgLogWriter redirects axchgLogf output and returns a restore func.
func setAxchgLogWriter(w io.Writer) (restore func()) {
	axchgLogMu.Lock()
	old := axchgLogWriter
	axchgLogWriter = w
	axchgLogMu.Unlock()
	return func() {
		axchgLogMu.Lock()
		axchgLogWriter = old
		axchgLogMu.Unlock()
	}
}

// tunnelSession is the per-cid state shared by the two pumps: AEAD, session
// MAC key, and an atomic nonce counter used by aread/aclose for replay
// protection on the server. Each request bumps nonce.Add(1).
type tunnelSession struct {
	aead       cipher.AEAD
	sessionKey [32]byte
	compressor *gproxy.Compressor
	nonce      atomic.Uint64
	readAck    atomic.Uint64
	// slot is the compact-wire (v4) alias the server assigned at the aopen
	// handshake. When set, every write/read/close/eof query addresses the
	// tunnel by this 3-char label instead of the 16-char cid, spending 13
	// more QNAME chars on payload per round. Key derivation and session MAC
	// keep using the full cid — the slot is pure wire addressing.
	slot string
	// codec (A5) is the per-stream dictionary codec installed after the
	// server acked the adict handshake. Written once by the dict shipper
	// goroutine; read atomically on every chunk encode/decode. Until it is
	// set, ts.compressor (the shared codec) serves both roles.
	codec atomic.Pointer[gproxy.Compressor]
	// extraUplinkState is the C1 mode of this tunnel (probing/active/off),
	// pinned per session — see the accessors below.
	extraUplinkState atomic.Int32
	// epoch counts partial resets (E4): transportPatience spent on
	// transport-class failures without the stream being torn down. Purely
	// observational — see startNewEpoch.
	epoch atomic.Uint64
}

// startNewEpoch marks a partial-reset boundary (E4) in the per-cid request
// series and returns the new epoch count. A "fresh session" is strictly
// forward-only:
//
//   - Nonces: the server's replay filter (acceptNonce) rejects anything below
//     nonceFloor-nonceReplayWindow and its response cache is keyed by request
//     nonce, so a nonce epoch may only ADVANCE. One nonce is burned as the
//     boundary marker (nextNonce), guaranteeing every request issued after the
//     reset carries a strictly larger nonce than every request issued before
//     it — a late pre-outage answer can never alias a post-reset attempt.
//   - Write/read sequence numbers are NOT touched: the server owns their
//     monotone per-cid series (seqAgentIn / seqOpToA). Renumbering the write
//     seq would lose bytes (applyAxchgWrite fast-paths seq <= seqAgentIn to a
//     bare "ACK" without re-applying) and resetting readAck would make the
//     server re-deliver retained outbound chunks the reorder buffer has
//     already consumed. The outstanding awrite job keeps its exact seq and
//     payload across the reset, which is what makes the resend idempotent.
func (ts *tunnelSession) startNewEpoch() uint64 {
	_ = ts.nextNonce() // boundary marker: post-reset nonces exceed all prior ones
	return ts.epoch.Add(1)
}

// extraUplink states (see BUGS-free C1 contract in UPGRADE.md): a tunnel
// starts PROBING — every write run rides the ADDITIONAL bundle until the
// path falsifies it — and clamps to ACTIVE on the first bundled ACK or to
// OFF on the first "ERR malformed", silently and permanently.
const (
	extraUplinkProbing int32 = iota
	extraUplinkActive
	extraUplinkOff
)

// extraUplinkAllowed is the process-wide C1 knob (flag -extra-uplink /
// ENV GDNS2TCP_EXTRA_UPLINK): when false the agent never probes the ADDITIONAL
// presentation at all — every write run uses classic QNAME chunks and the
// stream stays byte-identical (same sealed bytes, different labels).
var extraUplinkAllowed atomic.Bool

func init() { extraUplinkAllowed.Store(true) }

// extraUplinkEnabled reports whether write runs may still use the
// ADDITIONAL bundle presentation.
func (ts *tunnelSession) extraUplinkEnabled() bool {
	return extraUplinkAllowed.Load() && ts.extraUplinkState.Load() != extraUplinkOff
}

// noteExtraUplinkAck records the positive probe: the peer applied a bundled
// run, so both the peer and the route preserve the ADDITIONAL section.
func (ts *tunnelSession) noteExtraUplinkAck() {
	ts.extraUplinkState.CompareAndSwap(extraUplinkProbing, extraUplinkActive)
}

// disableExtraUplink pins classic QNAME chunks for the rest of the tunnel.
// Returns true only on the observable transition (first downgrade).
func (ts *tunnelSession) disableExtraUplink() bool {
	return ts.extraUplinkState.CompareAndSwap(extraUplinkProbing, extraUplinkOff) ||
		ts.extraUplinkState.CompareAndSwap(extraUplinkActive, extraUplinkOff)
}

// extraUplinkModeLabel renders the mode for status dumps.
func (ts *tunnelSession) extraUplinkModeLabel() string {
	switch ts.extraUplinkState.Load() {
	case extraUplinkActive:
		return "active"
	case extraUplinkOff:
		return "off"
	default:
		return "probing"
	}
}

// codecNow returns the codec that chunks of this tunnel are currently
// encoded/decoded with: the stream dictionary codec once the adict
// handshake completed, else the shared one installed at tunnel start.
func (ts *tunnelSession) codecNow() *gproxy.Compressor {
	if c := ts.codec.Load(); c != nil {
		return c
	}
	return ts.compressor
}

// wireID returns the tunnel label to put in args[0] of a v4-capable agent
// command: the compact slot when the handshake produced one, else the full
// cid (legacy shape, unchanged on the wire).
func (ts *tunnelSession) wireID(cid string) string {
	if ts != nil && ts.slot != "" {
		return ts.slot
	}
	return cid
}

// cidWidth is the QNAME label width of wireID() — the budget calculator
// spends only this many chars on the tunnel identity, so a v4 slot turns
// 13 saved chars into payload bytes (see maxWritePlaintextBytesWire).
func (ts *tunnelSession) cidWidth() int {
	if ts != nil && ts.slot != "" {
		return gproxy.WireSlotLabelLen
	}
	return fullCIDLabel
}

func (ts *tunnelSession) nextNonce() uint64 {
	return ts.nonce.Add(1)
}

// handleTunnel dials the target locally and bridges bytes through the DNS
// tunnel until either side closes.
func handleTunnel(cfg config, resolver *txtResolver, cid, target, pollID string, v2 bool) {
	handleTunnelContext(context.Background(), cfg, resolver, cid, target, pollID, v2)
}

func handleTunnelContext(parent context.Context, cfg config, resolver *txtResolver, cid, target, pollID string, v2 bool) {
	dialer := net.Dialer{Timeout: cfg.targetTimeout, KeepAlive: 30 * time.Second}
	upstream, err := dialer.DialContext(parent, "tcp", target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial %s for cid=%s: %v\n", target, cid, err)
		_, _ = confirmAgentOpen(cfg, resolver, cid, pollID, dialFailureStatus(err), v2)
		return
	}
	defer upstream.Close()
	// Шаг G: kill Nagle on the upstream so interactive byte echoes don't get
	// coalesced. KeepAlive is already armed via the Dialer above.
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	aead, err := gproxy.SessionAEAD(cfg.pass, cid)
	if err != nil {
		_, _ = confirmAgentOpen(cfg, resolver, cid, pollID, "unreachable", v2)
		return
	}
	compressor, err := gproxy.GetCompressor()
	if err != nil {
		_, _ = confirmAgentOpen(cfg, resolver, cid, pollID, "unreachable", v2)
		return
	}
	ts := &tunnelSession{
		aead:       aead,
		sessionKey: protocol.DeriveSessionKey(cfg.pass, cid),
		compressor: compressor,
	}
	slot, err := confirmAgentOpen(cfg, resolver, cid, pollID, "ok", v2)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aopen cid=%s: %v\n", cid, err)
		return
	}
	// Compact-wire slot (v4): every query after the handshake addresses the
	// tunnel by ts.wireID(cid). Written before any pump goroutine starts.
	ts.slot = slot
	cfg.metrics.streamOpened()
	defer cfg.metrics.streamClosed()
	// Worst-case budget assumes seq+nonce fit in 32 bits (= 8 hex chars
	// each). With 96 axchg workers and one seq per chunk, at 100K q/s
	// the cap is exceeded only after ~12 hours of continuous bulk —
	// well beyond reverseTTL. Server still parses any uint64 via base
	// 16, so a wraparound only causes the agent's query to overflow
	// the 253-char limit (FORMERR + tunnel close), not corruption.
	//
	// For sharded configs we budget against the *longest* configured
	// shard — a shorter shard would just leave headroom, but a longer
	// one would silently overflow QNAME once the RR cursor lands there.
	worstBuf := cfg.maxWritePlaintextBytes(8, 10, 8) - 1
	if worstBuf < 16 {
		fmt.Fprintf(os.Stderr, "domain %q too long: axchg plaintext budget is %d bytes, need at least 16\n", cfg.domain, worstBuf)
		_ = agentClose(cfg, resolver, ts, cid)
		return
	}

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := ctx.Done()
	stop := cancel

	runBidirectionalTunnel(cfg, tuningForCfg(cfg), resolver, ts, cid, upstream, done, stop)

	_ = upstream.Close()
	_ = agentClose(cfg, resolver, ts, cid)
}

func dialFailureStatus(err error) string {
	if isTimeout(err) {
		return "timeout"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Timeout() {
		return "timeout"
	}
	return "refused"
}

// cfg.retries controls how many times a worker retries one axchg round-trip
// before tearing down the tunnel. 1–5% UDP loss is normal on residential and
// cellular WAN; without retries, a bulk download trips `connection closed`
// mid-stream on the first dropped packet. Each retry resends the exact same
// nonce and QNAME, so the server's response cache can return the retained
// outbound chunk byte-for-byte. Write-bearing retries are also safe because
// the server fast-paths duplicate sequences without applying them twice.

// errServerSeq is the typed sentinel for the server's "ERR seq" response
// (agent's awrite seq is too far ahead of the server's drain). Workers
// match on this with errors.Is to apply backpressure without relying on
// fragile string equality.
var errServerSeq = errors.New("ERR seq")

// seqResyncError refines errServerSeq with the server's confirmed contiguous
// write sequence ("SYNC <hex>" answer segment). The worker uses `applied` to
// move a job's cursor to acknowledged state — chunks at or below `applied` are
// on the server already (the resends fast-path to "ACK"), so keeping them
// "unacked" only inflates the backlog that tripped the window in the first
// place.
type seqResyncError struct{ applied uint64 }

func (e *seqResyncError) Error() string { return "ERR seq" }
func (e *seqResyncError) Unwrap() error { return errServerSeq }

// errStreamFatal marks axchg failures that end the stream by definition and
// cannot heal by retrying: the server reported a terminal per-stream state
// ("ERR write" — writing to the operator socket failed and the server has
// already closed the connection, "ERR closed", "ERR auth", ...) or the answer
// is protocol-inconsistent (ACK mismatch, malformed PART framing). The error
// text is preserved verbatim so existing logs keep working; errors.Is(err,
// errStreamFatal) classifies it below.
var errStreamFatal = errors.New("axchg stream fatal")

type fatalAxchgError struct{ msg string }

func (e *fatalAxchgError) Error() string { return e.msg }
func (e *fatalAxchgError) Unwrap() error { return errStreamFatal }

// isFatalAxchgError reports whether an axchg round-trip failure must tear the
// stream down immediately. Everything else is transport — DNS timeouts,
// SERVFAIL/REFUSED, jumbled or truncated answers, pool socket failures, and
// even the server's "ERR seq" window refusal — and rides out forwarding or
// backlog stumbles inside the worker's patience budget instead of killing
// every open tunnel on the first storm.
//
// "ERR seq" especially MUST NOT be fatal: it is the server politely saying
// "you are too far ahead of my drain". Killing the worker there dropped the
// job's un-sent tail (a permanent sequence hole in the byte stream) AND
// cascaded stopAll() across every peer worker holding its own job — the
// observed agent-wide truncation under packet loss. The worker retries the
// job instead (and resyncs its cursor to the server's confirmed sequence when
// the answer carries the "SYNC <hex>" hint).
// backpressureRetryDelay paces resends of a refused awrite run ("ERR seq").
// stalls counts consecutive refusals that moved no cursor. The first stall
// retries within ~10ms (the refusal is usually a lost-ACK artifact and the
// resync hint just confirmed progress); persistent refusals back off
// geometrically to a 350ms ceiling — a holder must keep making attempts for
// as long as the tunnel lives, but never faster than the server can drain.
func backpressureRetryDelay(stalls int) time.Duration {
	if stalls < 1 {
		stalls = 1
	}
	if stalls > 7 {
		stalls = 7
	}
	base := time.Duration(1<<(stalls-1)) * 10 * time.Millisecond // 10..640ms
	if base > 350*time.Millisecond {
		base = 350 * time.Millisecond
	}
	return base/2 + time.Duration(rand.IntN(int(base/2)+1))
}

// errSeqMinResendWait is the floor for re-sending a refused awrite run that
// moved no cursor. BUG-7: below this the worker re-sends at wire-RTT rate
// (~25 q/s per jammed chunk) — observed as +34% excess queries on a 2MB bulk
// GET, all of them already-answered chunks re-sent after the server's answer
// arrived.
const errSeqMinResendWait = 25 * time.Millisecond

// errSeqResyncPace is the worker's "ERR seq" refusal step. It advances the
// job's cursor past the server's confirmed sequence (SYNC hint: chunks at or
// below applied are on the server already and merely ACKed late) and returns
// the re-send pacing for the refused run: the updated stall count and the
// wait before the next attempt.
//
// BUG-7: refusal pacing keys ONLY on THIS run's cursor progress (moved). The
// server's SYNC value creeps forward as OTHER workers' chunks drain while
// this run stands still — the applied-creep ladder reset that used to live in
// the caller kept resetting the stall counter on zero-progress refusals, so
// the run re-sent already-answered chunks at wire-RTT rate forever. Real
// progress (moved > 0) still re-sends the confirmed remainder at once (the
// healthy bulk path under lost ACKs); a refusal with no progress is floored
// at errSeqMinResendWait and backs off geometrically, but never punishes the
// job: the holder keeps its exact seq/payload and is never parked or dropped.
func errSeqResyncPace(job *awriteJob, applied uint64, resyncStalls int) (moved, stalls int, wait time.Duration) {
	for job.cursor < len(job.seqs) && job.seqs[job.cursor] <= applied {
		job.cursor++
		moved++
	}
	if moved > 0 {
		// BUG-7: only real progress of THIS run's cursor may reset the ladder.
		resyncStalls = 0
	}
	resyncStalls++
	// Three quick resends ride out transient refusals (the common case when
	// several streams share a window); only a genuinely stuck run escalates
	// into the backoff ceiling.
	if resyncStalls > 3 {
		wait = backpressureRetryDelay(resyncStalls - 3)
	}
	if moved == 0 && wait < errSeqMinResendWait {
		// BUG-7: a refusal with no cursor progress must never re-send at
		// wire-RTT rate. Floor the pace; the job is still held, never dropped.
		wait = errSeqMinResendWait
	}
	return moved, resyncStalls, wait
}

func isFatalAxchgError(err error) bool {
	return errors.Is(err, errStreamFatal)
}

// tunnelTuning groups every per-tunnel knob whose ideal value differs
// between UDP and TCP DNS transports. Splitting them lets each transport
// be tuned independently: bumping UDP worker count doesn't push TCP into
// pool-contention regression, and vice versa.
type tunnelTuning struct {
	// workers is the per-tunnel axchg worker goroutine count. Each
	// worker independently picks a write job from the queue (or issues
	// a pure-read pull) and runs one DNS round-trip.
	workers int
	// reorderCap bounds the per-cid reorder buffer for op→upstream
	// chunks. Sized as workers × 4 so a burst of out-of-order arrivals
	// can settle without overflow.
	reorderCap int
	// backpressureCap is the wall-clock budget a single worker spends
	// absorbing "ERR seq" retries before letting the error propagate.
	// Tuned generously — well short of reverseTTL (30 min) so a stuck
	// tunnel is torn down before the server's GC reclaims it, but long
	// enough to ride out goroutine-scheduling skew on the slowest seq.
	backpressureCap time.Duration
	// transportPatience is the wall-clock budget a single worker spends
	// riding out transport-class exchange failures (DNS timeout,
	// SERVFAIL/REFUSED, jumbled answer, dead pool socket) before it
	// partially resets the tunnel session (E4). A forwarding resolver that
	// stalls or drops answers for seconds must not kill every open tunnel;
	// on success the streak resets, and once the budget is spent the worker
	// starts a fresh nonce epoch and keeps retrying instead of tearing the
	// stream down (the operator sees a pause, not an EOF). Only fatal
	// classes — server-reported terminal states and protocol
	// inconsistencies — end the stream. Same ceiling rationale as
	// backpressureCap: the reset cadence stays well short of reverseTTL
	// (30 min) so a wedged tunnel is still re-validated against the server
	// regularly.
	transportPatience time.Duration
}

// udpTuning and tcpTuning are the two presets. UDP wins from more
// workers (per-RT CPU dominates on loopback / LAN, parallelism scales
// almost linearly). TCP saturates earlier because the DNS-over-TCP pool
// holds only `tcpPoolConns` sockets and adding workers past that just
// piles HoL contention onto the same conns.
var (
	udpTuning = tunnelTuning{
		workers:           96,
		reorderCap:        96 * 4,
		backpressureCap:   30 * time.Second,
		transportPatience: 60 * time.Second,
	}
	tcpTuning = tunnelTuning{
		workers:           32,
		reorderCap:        32 * 4,
		backpressureCap:   30 * time.Second,
		transportPatience: 60 * time.Second,
	}
	// Recursive resolvers frequently rate-limit the 32/96-worker direct
	// profile. Keep enough parallelism for interactive and LDAP traffic while
	// staying below typical per-client burst limits. Fan-out numbers are
	// live-measured (2MB SOCKS GET behind a 5%-loss forwarding resolver,
	// 2026-11-28): 8 workers 127.6s -> 16 66.0s -> 32 36.5s -> 64 32.3s ->
	// 96 32.8s. 32 sits at the knee of the curve; past ~64 the path itself
	// saturates while the query rate keeps doubling. -axchg-workers can
	// override per deployment.
	recursiveUDPTuning = tunnelTuning{
		workers:           32,
		reorderCap:        32 * 4,
		backpressureCap:   30 * time.Second,
		transportPatience: 30 * time.Second,
	}
	recursiveTCPTuning = tunnelTuning{
		workers:           32,
		reorderCap:        32 * 4,
		backpressureCap:   30 * time.Second,
		transportPatience: 30 * time.Second,
	}
)

func tuningForCfg(cfg config) tunnelTuning {
	var tuning tunnelTuning
	switch {
	case cfg.dnsPathKnown && cfg.dnsAuthoritative && cfg.tcp:
		tuning = tcpTuning
	case cfg.dnsPathKnown && cfg.dnsAuthoritative:
		tuning = udpTuning
	case cfg.dnsPathKnown && cfg.tcp:
		tuning = recursiveTCPTuning
	case cfg.dnsPathKnown:
		tuning = recursiveUDPTuning
	case cfg.tcp:
		tuning = tcpTuning
	default:
		tuning = udpTuning
	}
	// Explicit -axchg-workers overrides the profile's fan-out but keeps the
	// derived bookkeeping (reorder headroom) proportional.
	if cfg.axchgWorkers > 0 {
		tuning.workers = cfg.axchgWorkers
		tuning.reorderCap = cfg.axchgWorkers * 4
	}
	// Diagnostic/test knob: force the transport patience budget.
	if cfg.transportPatienceOverride > 0 {
		tuning.transportPatience = cfg.transportPatienceOverride
	}
	return tuning
}

// runBidirectionalTunnel replaces the prior pair of pumpOperatorToUpstream /
// pumpUpstreamToOperator goroutines with a single dispatcher backed by the
// axchg command. Every DNS query carries both directions: workers pick the
// next write job if there is one, otherwise issue a pure-read axchg.
//
// Throughput effect: on interactive traffic (SSH, REPL) each keystroke and
// echo pair fits inside one DNS round-trip instead of two — perceived RTT
// halves. Bulk traffic gets the full pipeline of N concurrent axchgs.
func runBidirectionalTunnel(cfg config, tuning tunnelTuning, resolver *txtResolver, ts *tunnelSession, cid string, upstream net.Conn, done <-chan struct{}, stop func()) {
	writeJobs := make(chan *awriteJob, tuning.workers)
	readResults := make(chan exchangeResult, tuning.workers)
	orderedReads := make(chan exchangeResult, tuning.reorderCap)
	internalStop := make(chan struct{})
	var stopOnce sync.Once
	stopAll := func() {
		stopOnce.Do(func() { close(internalStop) })
		stop()
	}
	var lifecycleWG sync.WaitGroup
	var activity halfCloseActivity
	// BUG-7: resident write seqs — the sum of len(seqs) over all live awrite
	// jobs (cut but not yet fully acked/abandoned). Bounded by the reader's
	// new-cut gate below so the un-written seq span never overdraws the
	// server's awrite window ("ERR seq" refusals for every stream).
	var awriteResidentSeqs atomic.Int64
	writerDone := make(chan struct{})
	writerErr := make(chan error, 1)
	lifecycleWG.Add(1)
	go func() {
		defer lifecycleWG.Done()
		defer close(writerDone)
		for result := range orderedReads {
			if err := writeAll(upstream, result.readData); err != nil {
				activity.pendingReads.Add(-1)
				writerErr <- err
				stopAll()
				return
			}
			// Read ACK means "written to the target", not merely received from
			// DNS. Advancing it here keeps server-side retransmission safe.
			ts.readAck.Store(result.readSeq)
			// The down link counter is delivery (exactly-once, target write
			// done), not receipt: re-sent chunks and duplicate answers must
			// not inflate it (O3).
			cfg.metrics.deliveredDown(len(result.readData))
			activity.lastData.Store(time.Now().UnixNano())
			activity.pendingReads.Add(-1)
		}
	}()
	writerClosed := false
	finishWriter := func() {
		if !writerClosed {
			writerClosed = true
			close(orderedReads)
		}
		<-writerDone
	}
	defer func() {
		stopAll()
		finishWriter()
		lifecycleWG.Wait()
	}()

	// A2: AIMD auto-tuning of the active worker fan-out (workerTuner).
	// Auto mode (no -axchg-workers) grants a 2x ceiling and spawns the
	// goroutines to match, so a slow/lossy path can find its own plateau
	// (~730 rounds/s on the reference rig); a manual -axchg-workers pins
	// the ceiling to the requested fan-out.
	workersSpawn := tuning.workers
	tuner := newWorkerTuner(int32(tuning.workers))
	if cfg.axchgWorkers == 0 {
		workersSpawn = min(tuning.workers*2, 256)
		tuner.growCeiling(int32(workersSpawn))
	}
	var activeLimit atomic.Int32
	activeLimit.Store(tuner.cur)
	var axchgSuccesses, axchgErrors atomic.Int64

	// Operator half-close state. When the read side returns CLOSED the
	// op→agent direction is over — but that is only the operator's write
	// EOF, not the end of the tunnel. The target's remaining reply still
	// has to flow, so the EOF is propagated to the upstream target as a
	// write-side half-close and the poll pool stays alive until the
	// target closes its side (upstream EOF → the normal teardown path)
	// or the idle grace below expires. Exiting the pool on CLOSED — the
	// previous behavior — tore the tunnel down with the target's reply
	// still in flight and silently truncated the operator's response
	// (echo harness: the target received and echoed all 65,536 bytes
	// while the operator got ~61.6K).
	var opHalfCloseOnce sync.Once
	var targetEOF atomic.Bool
	var targetFinalSeq atomic.Uint64
	var targetEOFOnce sync.Once
	const opClosedIdleGrace = 5 * time.Second

	lifecycleWG.Add(1)
	go func() {
		defer lifecycleWG.Done()
		const window = 3 * time.Second
		ticker := time.NewTicker(window)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-internalStop:
				return
			case <-ticker.C:
				succ := axchgSuccesses.Swap(0)
				errs := axchgErrors.Swap(0)
				activeLimit.Store(tuner.observe(succ, errs, window))
				cfg.metrics.setWorkersActive(int(tuner.cur), int(tuner.max))
			}
		}
	}()

	var workerWG sync.WaitGroup
	for i := 0; i < workersSpawn; i++ {
		workerWG.Add(1)
		go func(workerIdx int) {
			defer workerWG.Done()
			delay := cfg.pollMin
			jobs := (<-chan *awriteJob)(writeJobs)
			// Each worker holds a local shard cursor seeded with its
			// own index, so N workers × M shards spread evenly across
			// zones without any cross-worker contention. Single-domain
			// configs collapse to a constant (shardAuthDomains[0]).
			// Test fixtures may construct config{} without
			// parseFlags — fall back to cfg.pickShardAuthDomain which
			// derives from cfg.domain in that case.
			shardIdx := workerIdx
			pickShard := func() string {
				if len(cfg.shardAuthDomains) == 0 {
					return cfg.pickShardAuthDomain()
				}
				d := cfg.shardAuthDomains[shardIdx%len(cfg.shardAuthDomains)]
				shardIdx++
				return d
			}
			// job survives across outer iterations: a multi-chunk job (C1
			// bundles) is drained run by run, and only a job that is fully
			// acknowledged — or deliberately dropped — comes off the worker.
			var job *awriteJob
			// Leak trap (diagnostics, GDNS2TCP_TEST_CLIENTLOG-gated): a worker
			// must never exit while holding a partially-acked job — its un-sent
			// tail would silently become a sequence hole in the byte stream.
			// Any such exit is a bug.
			defer func() {
				if job != nil && os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" {
					fmt.Fprintf(os.Stderr, "LEAKED job on worker exit: seqs %x..%x len=%d cursor=%d\n", job.seqs[0], job.seqs[len(job.seqs)-1], len(job.seqs), job.cursor)
				}
			}()
			for {
				if targetEOF.Load() && activity.idle(time.Now(), opClosedIdleGrace) {
					stopAll()
					return
				}
				if targetEOF.Load() && activity.pendingWrites.Load() == 0 {
					targetEOFOnce.Do(func() {
						if err := agentEOF(cfg, resolver, ts, cid, targetFinalSeq.Load(), internalStop); err != nil {
							fmt.Fprintf(os.Stderr, "aeof cid=%s: %v\n", cid, err)
							stopAll()
						}
					})
				}
				// The A5 spike throttle caps how many workers race the DNS
				// path at once. It gates NEW work only — a worker already
				// holding an unacked awrite job MUST keep running: parked
				// behind this gate its chunks go silent, the server's
				// applied sequence stalls on that missing chunk, and from
				// there every chunk past the window is refused ("ERR seq")
				// — a self-inflicted sequence hole observed as a wedged
				// transfer. (Measured live: bounding a holder's park instead
				// of exempting it ran the same transfer 47% slower, A/B4
				// 2026-12-06 — throttling holders hurts twice.) The
				// invariant: a job with cursor < len(seqs) always gets its
				// rounds (or the tunnel breaks loudly).
				for job == nil && int32(workerIdx) >= activeLimit.Load() {
					t := time.NewTimer(500 * time.Millisecond)
					select {
					case <-done:
						t.Stop()
						return
					case <-internalStop:
						t.Stop()
						return
					case <-t.C:
					}
				}
				if job == nil {
					select {
					case <-done:
						return
					case <-internalStop:
						return
					case j, ok := <-jobs:
						if !ok {
							jobs = nil
						} else {
							job = j
						}
					default:
					}
				}
				if job == nil {
					// No write pending — wait briefly for either one to
					// appear or for a backoff tick. Pure-read axchgs poll
					// the server for op→agent data.
					timer := time.NewTimer(delay)
					select {
					case <-done:
						timer.Stop()
						return
					case <-internalStop:
						timer.Stop()
						return
					case j, ok := <-jobs:
						timer.Stop()
						if !ok {
							jobs = nil
						} else {
							job = j
						}
					case <-timer.C:
					}
				}
				var (
					res exchangeResult
					err error
				)
				// release hands the job's pooled buffer back exactly once
				// and drops it from the worker.
				release := func() {
					if job != nil {
						if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" && !job.done() {
							fmt.Fprintf(os.Stderr, "job DROPPED mid-way: seqs %x..%x len=%d cursor=%d res(writeAccepted=%v readClosed=%v readEmpty=%v) err=<%v>\n", job.seqs[0], job.seqs[len(job.seqs)-1], len(job.seqs), job.cursor, res.writeAccepted, res.readClosed, res.readEmpty, err)
						}
						activity.pendingWrites.Add(-1)
						awriteResidentSeqs.Add(-int64(len(job.seqs))) // BUG-7: window accounting
						job.releaseBufs()
						job = nil
					}
				}
				haveJob := job != nil
				cursorBefore := 0
				if haveJob {
					cursorBefore = job.cursor
				}
				var (
					backpressureStart time.Time
					transportStart    time.Time
					transportFails    int
					extraBlindFails   int // consecutive blind failures of bundled runs
					resyncStalls      int // consecutive "ERR seq" refusals with no cursor progress
				)
				for {
					shardAuth := pickShard()
					if haveJob {
						res, err = agentExchangeJob(cfg, resolver, ts, cid, job, shardAuth, internalStop)
					} else {
						res, err = agentExchangeJob(cfg, resolver, ts, cid, nil, shardAuth, internalStop)
					}
					if err == nil {
						break
					}
					if errors.Is(err, errExtraUnsupported) {
						// Silent downgrade (C1): pin classic chunks for this
						// tunnel and retry the same run immediately — the
						// sealed bytes are presentation-independent, so the
						// classic re-send is the identical ciphertext just
						// labeled differently. No error surface, no restart.
						if ts.disableExtraUplink() {
							cfg.metrics.extraUplinkFallback()
							axchgLogf("axchg cid=%s: ADDITIONAL uplink not preserved by route/peer; falling back to QNAME chunks\n", cid)
						}
						continue
					}
					if haveJob && errors.Is(err, errServerSeq) {
						// Window refusal ("ERR seq"): the run sits too far ahead of the
						// server's drain. This is backpressure, never a teardown — the job
						// keeps its exact seq/payload and the same sealed bytes go out again
						// on the next round. When the answer carries the "SYNC <applied>"
						// hint the cursor resyncs to the server's confirmed state first:
						// chunks at or below `applied` are already on the server and merely
						// ACKed late (lost answer, replay), so removing them from the
						// pending span shrinks the very backlog that tripped the window.
						var applied uint64 // the answer's "SYNC <hex>" hint when present
						var sre *seqResyncError
						if errors.As(err, &sre) {
							applied = sre.applied
						}
						// BUG-7: refusal pacing is per-run progress; global
						// drain movement (the server's SYNC creeping forward on
						// OTHER workers' chunks) must not reset the ladder of
						// this zero-progress run — see errSeqResyncPace.
						moved, stalls, wait := errSeqResyncPace(job, applied, resyncStalls)
						resyncStalls = stalls
						if moved > 0 && os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" {
							fmt.Fprintf(os.Stderr, "seq resync: applied=%x moved=%d seqs %x..%x cursor=%d/%d\n", applied, moved, job.seqs[0], job.seqs[len(job.seqs)-1], job.cursor, len(job.seqs))
						}
						if job.done() {
							// The resync acknowledged the whole job — finish the round as
							// a successful write (no read data to hand up).
							res = exchangeResult{ackedWriteSeq: applied, writeAccepted: true, readEmpty: true}
							break
						}
						if backpressureStart.IsZero() {
							backpressureStart = time.Now()
						}
						if time.Since(backpressureStart) > tuning.backpressureCap {
							// Resilience for a slow drain: reset the patience clock and keep
							// the job. backpressureCap no longer funnels into a fatal break —
							// a job with an un-sent tail is NEVER dropped while the tunnel
							// lives; the wait here only paces resends.
							epoch := ts.startNewEpoch()
							axchgLogf("axchg cid=%s: write backlog past %s (epoch %d), still holding seqs %x..%x cursor=%d\n", cid, tuning.backpressureCap, epoch, job.seqs[0], job.seqs[len(job.seqs)-1], job.cursor)
							backpressureStart = time.Now()
						}
						// Pacing of the refused-run resend (BUG-7) lives in
						// errSeqResyncPace: a resync that MOVED this run's
						// cursor re-sends the confirmed remainder at once, a
						// standing refusal backs off — and a zero-progress
						// re-send never rides the wire RTT (the self-generated
						// DNS storm of BUG-5).
						timer := time.NewTimer(wait)
						select {
						case <-done:
							timer.Stop()
							release()
							return
						case <-internalStop:
							timer.Stop()
							release()
							return
						case <-timer.C:
						}
						continue
					}
					// Transport-class failure: a forwarding resolver that
					// stalls, drops or jumbles answers must not tear down
					// every open stream. Each attempt issues a fresh read
					// nonce while the awrite job keeps its exact seq and
					// payload (server-side duplicate absorption — applyAxchgWrite
					// fast-paths seq <= seqAgentIn to "ACK" without re-applying —
					// makes the resend idempotent), and the worker retries
					// within transportPatience. Fatal classes — server-reported
					// terminal states and protocol inconsistencies — skip this
					// and close below.
					if isFatalAxchgError(err) {
						break
					}
					// C1: a bundled run can also die by SILENCE — a forwarding
					// path with a small UDP buffer truncates the oversized
					// query into nothing at all, so the "ERR malformed" strip
					// signal never comes back. Three blind transport failures
					// of bundled runs pin classic chunks for the tunnel: the
					// classic query is small enough for any path and carries
					// the very same sealed bytes — silent fallback, no stall.
					if haveJob && ts.extraUplinkEnabled() {
						extraBlindFails++
						if extraBlindFails >= 3 {
							if ts.disableExtraUplink() {
								cfg.metrics.extraUplinkFallback()
								axchgLogf("axchg cid=%s: bundled queries unanswered (route drops large queries?); falling back to QNAME chunks\n", cid)
							}
							extraBlindFails = 0
							continue
						}
					} else {
						extraBlindFails = 0
					}
					if transportStart.IsZero() {
						transportStart = time.Now()
					} else if spent := time.Since(transportStart); spent > tuning.transportPatience {
						// E4 partial reset: the transport patience budget is
						// spent, but the failure class is still transient.
						// Killing the axchg worker here used to propagate to
						// fatalFail + stopAll — an EOF on the operator's SOCKS
						// connection for what is just a DNS blackhole. Instead
						// start a fresh session epoch (see startNewEpoch: nonces
						// advance past every pre-reset request, write/read
						// sequence numbers and readAck carry over untouched so
						// the byte stream stays SHA-exact), grant a fresh
						// patience budget and keep retrying the outstanding job.
						// The operator sees a pause, not an EOF. transportFails
						// is kept so the backoff stays at its ceiling for as long
						// as the outage lasts.
						epoch := ts.startNewEpoch()
						axchgLogf("axchg cid=%s: partial reset after %s (epoch %d): %v\n", cid, spent.Round(time.Millisecond), epoch, err)
						transportStart = time.Now()
					}
					transportFails++
					cfg.metrics.transportFail()
					backoff := time.Duration(min(transportFails, 4)) * retryBackoff
					jitter := time.Duration(rand.IntN(int(retryBackoff)))
					if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" && job != nil {
						fmt.Fprintf(os.Stderr, "backoff sleep %s (fail#%d) holding seqs %x..%x cursor=%d err=%v\n", backoff+jitter, transportFails, job.seqs[0], job.seqs[len(job.seqs)-1], job.cursor, err)
					}
					timer := time.NewTimer(backoff + jitter)
					select {
					case <-done:
						timer.Stop()
						release()
						return
					case <-internalStop:
						timer.Stop()
						release()
						return
					case <-timer.C:
					}
					continue
				}
				wroteBytes := 0
				if err == nil && haveJob {
					activity.lastData.Store(time.Now().UnixNano())
					// agentExchangeJob advanced the cursor past the run's
					// acknowledged chunks; that span is what this round wrote.
					wroteBytes = job.plaintextLen(cursorBefore, job.cursor)
					// Keep pumping the remainder of a multi-chunk job. A
					// "CLOSED" head (write accepted nothing) or a fully acked
					// job comes off here — same drop semantics the
					// single-chunk era had.
					if job.done() || !res.writeAccepted {
						release()
					}
				}
				if err != nil {
					release()
					if errors.Is(err, context.Canceled) {
						return
					}
					axchgErrors.Add(1)
					cfg.metrics.fatalFail()
					axchgLogf("axchg cid=%s (%d attempts): %v\n", cid, cfg.retries, err)
					stopAll()
					return
				}
				axchgSuccesses.Add(1)
				cfg.metrics.round(res, wroteBytes)
				if len(res.readData) > 0 {
					activity.lastData.Store(time.Now().UnixNano())
				}
				select {
				case readResults <- res:
				case <-done:
					return
				case <-internalStop:
					return
				}
				if res.readClosed {
					// The operator's write side is done: propagate its EOF to
					// the target exactly once, then keep the poll pool alive
					// so the target's remaining reply still reaches the
					// operator through awrite.
					opHalfCloseOnce.Do(func() {
						if tc, ok := upstream.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
						activity.closedAt.Store(time.Now().UnixNano())
						fmt.Fprintf(os.Stderr, "upstream half-close cid=%s (operator EOF)\n", cid)
					})
					if targetEOF.Load() && activity.pendingWrites.Load() == 0 {
						targetEOFOnce.Do(func() {
							if err := agentEOF(cfg, resolver, ts, cid, targetFinalSeq.Load(), internalStop); err != nil {
								fmt.Fprintf(os.Stderr, "aeof cid=%s: %v\n", cid, err)
							}
						})
						stopAll()
						return
					}
					if activity.idle(time.Now(), opClosedIdleGrace) {
						fmt.Fprintf(os.Stderr, "axchg cid=%s: target idle past %v after operator EOF, closing\n", cid, opClosedIdleGrace)
						stopAll()
						return
					}
					if !haveJob {
						// Op→agent direction is over; back off while the
						// target's reply trickles through the read side.
						delay *= 2
						if delay > cfg.pollMax {
							delay = cfg.pollMax
						}
						continue
					}
					// Write-bearing CLOSED: the write was acknowledged, so the
					// round-trip did useful work — fall through and keep the
					// worker's cadence at poll-min.
				} else if res.readEmpty && !haveJob {
					// B4 (idle pacing): pure-read idle rounds move no bytes —
					// on a path that just dropped or stalled a query (this
					// round needed transport backoff) they are pure noise:
					// each extra poll is itself another loss opportunity.
					// Jump straight to the poll ceiling instead of ramping
					// from pollMin; write jobs still interrupt any sleep.
					delay = paceIdlePollDelay(delay, cfg.pollMax, transportFails > 0, cfg.idlePace)
				} else {
					delay = cfg.pollMin
				}
			}
		}(i)
	}

	// Upstream reader: target -> writeJobs channel. Blocking Read; a second
	// goroutine watches done/internalStop and pokes the socket with a
	// time-in-the-past deadline so the blocked Read returns immediately.
	// This eliminates the previous 100 ms polling loop which used to add up
	// to ~100 ms tail latency on the first byte from upstream.
	//
	// The read fills a staging buffer that the chunk packer drains into as
	// many budget-fitting write chunks as the compressor allows (A4); the
	// compressor's 1-byte flag prefix is part of the seal-input budget that
	// pickWriteChunkLen enforces, so an incompressible chunk degrades to
	// exactly the old fixed budget and can never overflow the name-length cap.
	lifecycleWG.Add(1)
	go func() {
		defer lifecycleWG.Done()
		select {
		case <-done:
		case <-internalStop:
		}
		// DNS admission waits on internalStop, so parent cancellation must
		// release queued workers as well as interrupt the target socket.
		stopAll()
		_ = upstream.SetReadDeadline(time.Unix(1, 0))
		_ = upstream.SetWriteDeadline(time.Unix(1, 0))
	}()
	lifecycleWG.Add(1)
	go func() {
		defer lifecycleWG.Done()
		var seq uint64
		// Budget only changes when hexWidth(seq+1) rolls over the next
		// power-of-16 boundary (seq = 15, 255, 4095, 65535, …). Caching
		// the last (width, budget) pair skips the arithmetic + string-
		// length work on the other ~99.9% of iterations.
		var cachedSeqWidth int
		var cachedAckWidth int
		var cachedBudget int
		// Compression-aware chunk packing (A4): a single upstream Read
		// fills a staging buffer that several chunks may drain, so a
		// compressible stream carries multiple plaintexts per DNS round
		// instead of leaving the QNAME headroom unused. Jobs copy their
		// chunk into their own pooled buffer (bufPtr below) so the shared
		// staging buffer never backs two concurrent workers.
		var stagePtr *[]byte
		var carry []byte
		var readErr error        // sticky final-Read error, honored once carry drains
		ratioHint := 0.0         // 0 = unknown; pickWriteChunkLen bootstraps on first use
		idWidth := ts.cidWidth() // 3 chars on v4 slot wire, 16 on legacy
		readCap := max(cfg.maxWritePlaintextBytesWire(8, 10, 8, idWidth)*8, 2048)
		// A5 warmup capture: the first StreamDictWarmup bytes upstream are
		// the sampling ground for the per-stream dictionary. Once shipped
		// (async) and acked, the codec swap rides ts.codec; until then the
		// reader keeps packing with the shared codec.
		var warmupBuf []byte
		dictArmed := false
		for {
			if len(carry) == 0 {
				if readErr != nil {
					// All bytes from the final Read have been chunked and
					// queued: honor the sticky error exactly like the
					// single-Read path did.
					select {
					case <-done:
						return
					case <-internalStop:
						return
					default:
					}
					if errors.Is(readErr, io.EOF) {
						fmt.Fprintf(os.Stderr, "upstream EOF cid=%s\n", cid)
					} else {
						fmt.Fprintf(os.Stderr, "upstream read cid=%s: %v\n", cid, readErr)
					}
					// Preserve operator-to-target traffic after target FIN. Workers
					// keep pure-read polling once queued replies have drained.
					if !errors.Is(readErr, io.EOF) {
						stopAll()
						return
					}
					targetFinalSeq.Store(seq)
					activity.closedAt.CompareAndSwap(0, time.Now().UnixNano())
					targetEOF.Store(true)
					close(writeJobs)
					return
				}
				if stagePtr != nil {
					gproxy.PutBuf(stagePtr)
				}
				// The deadline-poke watcher above unblocks this Read on
				// every teardown path (done/internalStop).
				stagePtr = gproxy.GetBuf(readCap)
				n, err := upstream.Read(*stagePtr)
				if n > 0 {
					carry = (*stagePtr)[:n]
					if cfg.zstdStreamDict && !dictArmed {
						room := gproxy.StreamDictWarmup - len(warmupBuf)
						take := n
						if take > room {
							take = room
						}
						warmupBuf = append(warmupBuf, (*stagePtr)[:take]...)
						if len(warmupBuf) >= gproxy.StreamDictWarmup {
							dictArmed = true
							maybeShipStreamDict(cfg, resolver, ts, cid, warmupBuf)
							warmupBuf = nil
						}
					}
				} else {
					// Read returned (0, err) — buf was untouched, return it
					// straight to the pool so it doesn't escape the GC.
					gproxy.PutBuf(stagePtr)
					stagePtr = nil
				}
				if err != nil {
					readErr = err
				}
				continue
			}
			// BUG-7 (root overdraw fix): gate NEW cuts on the resident
			// un-acked write-seq span. Held multi-chunk jobs used to keep
			// 768-2048 seqs resident against the server's awrite window
			// (awriteWindowSeqs=512) and every stream sharing the window then
			// drew "ERR seq" refusals. This waits in the READER before cutting
			// — a worker holding a mid-job run is never parked here (7e35321:
			// holders must not be parked); only starting new cuts is delayed.
			// BUG-7 (second root): the cut size is DYNAMIC — sampled once here
			// so the gate below and the cut loop share the same bound. Batch
			// only while the ADDITIONAL bundle actually carries the run; in
			// classic presentation a multi-chunk job just drains run-by-run
			// (job cursor, "ERR seq" refusals) and costs wall without saving
			// queries — 932a540's unconditional 8-chunk jobs cost +27% wall
			// in classic presentation (live A/B on the rig).
			cutBatch := ts.writeCutBatch()
			for !canCutWriteRun(awriteResidentSeqs.Load(), cutBatch) {
				t := time.NewTimer(5 * time.Millisecond)
				select {
				case <-done:
					t.Stop()
					return
				case <-internalStop:
					t.Stop()
					return
				case <-t.C:
				}
			}
			// Cut up to cutBatch (= awriteBatchCut while the extra uplink is
			// ACTIVE, else 1) chunks from the staging buffer into ONE job
			// (C1): a job's unacked run rides one DNS round-trip — an
			// ADDITIONAL bundle while the extra channel is up, or one
			// chunk per query after a silent downgrade — so batching at the
			// cut is what turns bytes/query from the ~85 B QNAME budget into
			// a bundle. BUG-7: single-chunk cuts unless the run will actually
			// ride a bundle; multi-chunk jobs in classic presentation cost
			// +27% wall (932a540) with identical wire traffic. Trickle
			// traffic simply produces 1-chunk jobs: the loop stops the moment
			// the staging buffer runs dry, never waiting to fill a bundle.
			var (
				seqs    []uint64
				chunks  [][]byte
				bufPtrs []*[]byte
			)
			releaseCut := func() {
				for _, bp := range bufPtrs {
					gproxy.PutBuf(bp)
				}
			}
			for len(chunks) < cutBatch {
				if nonceGuardExceeded(seq, ts.nonce.Load(), tuning.workers) {
					fmt.Fprintf(os.Stderr, "axchg cid=%s: seq/nonce approaching 32-bit cap, closing tunnel\n", cid)
					releaseCut()
					stopAll()
					return
				}
				seqWidth := hexWidth(seq + 1)
				// The read-ack label is "a-<hex(readAck)>"; predict its width
				// one boundary ahead like seqWidth so neither label can roll
				// wider than the budget assumed for the buffered chunk.
				ackWidth := hexWidth(ts.readAck.Load()+1) + 2
				if seqWidth != cachedSeqWidth || ackWidth != cachedAckWidth {
					cachedSeqWidth = seqWidth
					cachedAckWidth = ackWidth
					// cachedBudget is the seal-input cap (flag byte included)
					// the QNAME length allows — the constraint pickWriteChunkLen
					// packs plaintext against.
					cachedBudget = cfg.maxWritePlaintextBytesWire(seqWidth, ackWidth, 8, idWidth)
					ratioHint = 0 // budget moved; let the packer re-learn
				}
				n, ratio := pickWriteChunkLen(ts.codecNow(), carry, cachedBudget, ratioHint)
				ratioHint = ratio
				bufPtr := gproxy.GetBuf(n)
				copy(*bufPtr, carry[:n])
				carry = carry[n:]
				seq++
				seqs = append(seqs, seq)
				chunks = append(chunks, (*bufPtr)[:n])
				bufPtrs = append(bufPtrs, bufPtr)
				if len(carry) == 0 {
					break
				}
			}
			if len(carry) == 0 && stagePtr != nil {
				gproxy.PutBuf(stagePtr)
				stagePtr = nil
			}
			activity.lastData.Store(time.Now().UnixNano())
			activity.pendingWrites.Add(1)
			awriteResidentSeqs.Add(int64(len(seqs))) // BUG-7: window accounting
			job := &awriteJob{
				seqs:    seqs,
				data:    chunks,
				bufPtrs: bufPtrs,
			}
			if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" {
				fmt.Fprintf(os.Stderr, "job cut: seqs %x..%x len=%d\n", seqs[0], seqs[len(seqs)-1], len(seqs))
			}
			select {
			case writeJobs <- job:
			case <-done:
				activity.pendingWrites.Add(-1)
				awriteResidentSeqs.Add(-int64(len(job.seqs))) // BUG-7: window accounting
				job.releaseBufs()
				return
			case <-internalStop:
				activity.pendingWrites.Add(-1)
				awriteResidentSeqs.Add(-int64(len(job.seqs))) // BUG-7: window accounting
				job.releaseBufs()
				return
			}
		}
	}()

	lifecycleWG.Add(1)
	go func() {
		defer lifecycleWG.Done()
		workerWG.Wait()
		close(readResults)
	}()

	// Read reorder + writer: in-order delivery to upstream.
	// Don't kill the tunnel on the first CLOSED — drain remaining results
	// so in-flight DATA chunks are not discarded.
	nextSeq := uint64(1)
	pending := make(map[uint64][]byte, tuning.reorderCap)
	for r := range readResults {
		if r.readClosed {
			continue
		}
		if r.readEmpty || len(r.readData) == 0 {
			continue
		}
		if r.readSeq < nextSeq {
			// Duplicate delivery of an already-written seq (retransmit,
			// hedged answer, re-pull). Count it for observability, then
			// drop: the target must never see the bytes twice.
			cfg.metrics.downDuplicateChunk()
			continue
		}
		if _, exists := pending[r.readSeq]; !exists {
			activity.pendingReads.Add(1)
		} else {
			cfg.metrics.downDuplicateChunk()
		}
		pending[r.readSeq] = r.readData
		if !enqueueContiguous(pending, &nextSeq, orderedReads, done, internalStop) {
			stopAll()
			drainExchange(readResults)
			return
		}
		if len(pending) > tuning.reorderCap {
			fmt.Fprintf(os.Stderr, "axchg cid=%s: [E4c:reorder-overflow] reorder buffer overflow (lost seq %d?), closing\n", cid, nextSeq)
			stopAll()
			drainExchange(readResults)
			return
		}
	}
	// readResults closed → all workers exited (clean teardown path).
	// Queue any final contiguous reads, then warn if a gap left data stranded:
	// the operator will see EOF mid-stream rather than silent truncation.
	// Flush BEFORE stopAll so enqueueContiguous can still write to orderedReads.
	_ = enqueueContiguous(pending, &nextSeq, orderedReads, done, internalStop)
	deadline := cfg.targetTimeout
	if deadline <= 0 {
		deadline = 5 * time.Second
	}
	_ = upstream.SetWriteDeadline(time.Now().Add(deadline))
	finishWriter()
	stopAll()
	select {
	case err := <-writerErr:
		fmt.Fprintf(os.Stderr, "axchg cid=%s: [E4c:flush-budget] target write: %v\n", cid, err)
	default:
	}
	if len(pending) > 0 {
		fmt.Fprintf(os.Stderr, "axchg cid=%s: [E4c:truncation] stream truncated at seq %d, %d chunks lost\n", cid, nextSeq, len(pending))
	}
}

// enqueueContiguous moves in-order DNS results to the dedicated target writer.
// Keeping socket writes off the result-dispatch goroutine prevents a full-
// duplex cycle where a target blocks writing its response until it can read,
// while the agent has stopped reading because all axchg workers are waiting to
// publish more read results. ACK advancement remains in the writer goroutine.
func enqueueContiguous(pending map[uint64][]byte, nextSeq *uint64, out chan<- exchangeResult, done, internalStop <-chan struct{}) bool {
	for {
		data, ok := pending[*nextSeq]
		if !ok {
			return true
		}
		result := exchangeResult{readData: data, readSeq: *nextSeq}
		select {
		case out <- result:
			delete(pending, *nextSeq)
			*nextSeq++
		case <-done:
			return false
		case <-internalStop:
			return false
		}
	}
}

func drainExchange(ch <-chan exchangeResult) {
	for range ch {
	}
}

// awriteBatchCut is how many consecutive stream chunks the reader packs
// into one job. A job's run rides one DNS query when the ADDITIONAL uplink
// is up (C1), so this is the uplink multiplier: ~8x the bytes/query of a
// single QNAME chunk. Sized so the queued work (channel + workers) stays
// inside the server's awriteWindow of 512 chunks — "ERR seq" backpressure
// remains the hard guard either way. BUG-7: only applied while the tunnel's
// extra uplink is ACTIVE — see writeCutBatch.
const awriteBatchCut = 8

// writeCutBatch is the EFFECTIVE cut size for this tunnel right now:
// awriteBatchCut only while the ADDITIONAL bundle presentation is actually
// ACTIVE (one multi-chunk run rides one DNS round-trip), else 1. BUG-7: in
// classic presentation (probing, silently downgraded, or -extra-uplink=false)
// an 8-chunk job drains run-by-run against the server's awrite window —
// 768-2048 resident seqs, wall-to-wall "ERR seq" refusals and per-round
// cursor bookkeeping. Bisect evidence: 932a540's unconditional 8-chunk jobs
// cost +27% wall in classic presentation with identical wire traffic. One
// chunk per job is the known-good f0adc46 shape; the C1 integrity fixes
// (seal-once per seq, non-fatal "ERR seq", readAck) are orthogonal to it.
func (ts *tunnelSession) writeCutBatch() int {
	if ts.extraUplinkState.Load() == extraUplinkActive {
		return awriteBatchCut
	}
	return 1
}

// awriteWindowSeqs mirrors the server's awriteWindow (internal/dnsserver/
// proxy.go): a write sequence more than this far ahead of the server's drain
// is refused with "ERR seq". The client must not import the server package,
// so the invariant is duplicated here; errServerSeq stays the hard guard.
const awriteWindowSeqs = 512

// canCutWriteRun reports whether the upstream reader may start cutting a NEW
// awrite job of effective size batch: BUG-7 — held multi-chunk jobs kept
// 768-2048 un-acked seqs resident against awriteWindowSeqs=512 and drew
// "ERR seq" refusals for every stream sharing the window (the root of the
// +34% excess-query storm on bulk GETs). The resident span plus the largest
// possible cut (the batch actually being cut, NOT a constant) must fit the
// window. This gates NEW cuts only — a worker holding a mid-job run is never
// parked (7e35321: holders must not be parked); the wait lives in the reader.
func canCutWriteRun(pendingWriteSeqs int64, batch int) bool {
	return pendingWriteSeqs+int64(batch) <= awriteWindowSeqs
}

type awriteJob struct {
	seqs    []uint64  // strictly consecutive chunk sequence numbers
	data    [][]byte  // plaintext chunks; data[i] is backed by bufPtrs[i]
	bufPtrs []*[]byte // pooled buffers; releaseBufs hands them all back
	// sealed memoizes the AEAD ciphertexts: a chunk is sealed EXACTLY ONCE
	// per sequence number and every retransmission — and every alternate
	// wire presentation of the same run — re-sends these exact bytes. The
	// seal nonce is (direction, seq) by design (idempotent retries), so
	// re-encoding and resealing the same seq after a codec flip would be an
	// AES-GCM nonce reuse (BUG-6).
	sealed [][]byte
	// cursor is the index of the first chunk not yet acknowledged by the
	// server. A round-trip carries a run of consecutive chunks (an
	// ADDITIONAL bundle, or one classic QNAME chunk) and advances the
	// cursor past every sequence number its ACK covered.
	cursor int
}

// done reports whether every chunk of the job has been acknowledged.
func (j *awriteJob) done() bool { return j.cursor >= len(j.seqs) }

// releaseBufs returns the job's pooled chunk buffers exactly once.
func (j *awriteJob) releaseBufs() {
	for _, bp := range j.bufPtrs {
		gproxy.PutBuf(bp)
	}
	j.bufPtrs = nil
}

// planRun picks the wire presentation for the job's unacked chunks: an
// ADDITIONAL bundle of as many chunks as fit the transport's query budget
// while the tunnel still uses the extra channel (C1), else one classic QNAME
// chunk. Runs are deterministic — sealed bytes, cursor and the pinned mode —
// so a retry after any failure re-sends exactly the same chunks.
func (j *awriteJob) planRun(cfg config, ts *tunnelSession) (chunks [][]byte, bundled bool) {
	pending := j.sealedChunks(ts)[j.cursor:]
	if ts.extraUplinkEnabled() {
		budget := gproxy.ExtraUplinkRDBudget(cfg.tcp)
		size := 0
		n := 0
		for n < len(pending) && n < gproxy.ExtraUplinkMaxChunks {
			add := gproxy.ExtraUplinkFrameLen + len(pending[n])
			if size+add > budget {
				break
			}
			size += add
			n++
		}
		if n > 0 {
			return pending[:n], true
		}
	}
	return pending[:1], false
}

// plaintextLen sums the plaintext bytes of the chunk span [from, to) — the
// per-round uplink accounting.
func (j *awriteJob) plaintextLen(from, to int) int {
	total := 0
	for _, chunk := range j.data[from:to] {
		total += len(chunk)
	}
	return total
}

// sealedChunks returns the ciphertexts for this job's chunks, sealing on
// first use and reusing the cached bytes afterwards. The codec snapshot is
// taken ONCE (ts.codecNow()): the adict handshake may swap codecs while a
// job is in flight, and a codec swap must never change bytes already bound
// to a sequence number. Decode across the swap stays valid by construction —
// the replacement codec still decodes 0x00/0x01/0x02 frames.
func (j *awriteJob) sealedChunks(ts *tunnelSession) [][]byte {
	if j.sealed != nil {
		return j.sealed
	}
	codecNow := ts.codecNow()
	out := make([][]byte, len(j.data))
	for i := range j.data {
		compressed := codecNow.Encode(j.data[i])
		out[i] = gproxy.SealChunk(ts.aead, gproxy.DirClientToServer, j.seqs[i], compressed)
	}
	j.sealed = out
	return out
}

// maxAxchgWritePlaintextBytes returns the largest raw byte count we can
// place in a single axchg DNS query name without exceeding 253 printable
// chars. The layout is:
//
//	cid(16) . writeSeq(seqWidth) . [dataLabels...] . ["x-tcp"(5)] . readNonce(nonceWidth) . smac(8) . "axchg"(5) . domain
//
// seqWidth / ackWidth / nonceWidth let the caller pass the *actual* label
// widths of the seq, read-ack ("a-<hex>") and nonce to be sent. Passing the
// worst-case widths (8, 10, 8) is the conservative startup check; passing
// the predicted next-iteration widths lets the reader reclaim the chars the
// worst-case reserves but rarely uses, translating to a few extra plaintext
// bytes per chunk.
//
// The tcp flag adds 6 chars (label + dot) when present.
//
// Returns the math-computed budget without clamping; a domain long enough to
// drive the result toward zero or negative makes axchg infeasible at this
// transport, and handleTunnel refuses to start in that case. Silently
// returning a fallback budget here would yield queries that exceed 253 chars
// and the server would FORMERR every round-trip.
func (c config) maxWritePlaintextBytes(seqWidth, ackWidth, nonceWidth int) int {
	return c.maxWritePlaintextBytesWire(seqWidth, ackWidth, nonceWidth, fullCIDLabel)
}

// maxWritePlaintextBytesWire is maxWritePlaintextBytes with an explicit
// tunnel-label width: fullCIDLabel (16) is the conservative shape used for
// startup checks and pre-handshake chunks, gproxy.WireSlotLabelLen (3) once
// the v4 handshake granted a compact slot — 13 more QNAME chars for payload.
func (c config) maxWritePlaintextBytesWire(seqWidth, ackWidth, nonceWidth, cidWidth int) int {
	reserve := 0
	if !c.tcp && c.protocolMode != nil && c.protocolMode.Load() >= agentProtocolV3 {
		reserve = 12 // First fragments carry r-<budget>-0; continuations omit write ciphertext.
	}
	return maxAxchgWriteWithReserve(c.longestBudgetDomain(), c.tcp, seqWidth, ackWidth, nonceWidth, reserve, cidWidth)
}
func maxAxchgWritePlaintextBytes(domain string, tcp bool, seqWidth, ackWidth, nonceWidth int) int {
	return maxAxchgWriteWithReserve(domain, tcp, seqWidth, ackWidth, nonceWidth, 0, fullCIDLabel)
}

// pickWriteChunkLen is the agent-side handle for the shared compression-aware
// packer (gproxy.PickWriteChunkLen, internal/proxy/pack.go): the server's
// downlink packer (A4c) shares the exact algorithm, so both directions measure
// density the same way. This wrapper keeps the historical name at the call
// sites and tests of this package.
func pickWriteChunkLen(c *gproxy.Compressor, src []byte, budget int, ratioHint float64) (int, float64) {
	return gproxy.PickWriteChunkLen(c, src, budget, ratioHint)
}

// fullCIDLabel is the tunnel-identity label width on the legacy wire: the
// 16-hex-char cid. Compact wire (v4) substitutes gproxy.WireSlotLabelLen.
const fullCIDLabel = 16

func maxAxchgWriteWithReserve(domain string, tcp bool, seqWidth, ackWidth, nonceWidth, reserve, cidLabel int) int {
	const (
		dnsNameMax = 253
		smacLabel  = 7 // 4-byte MAC encoded as 7 base32 chars (NoPadding)
		cmdLabel   = 5 // "axchg"
		// baseDots counts the fixed label joins:
		// cid.seq | seq.ack | ack.nonce | nonce.smac | smac.axchg | axchg.domain.
		baseDots = 6
		// dataLabelDotSlack covers the join dot of every additional data
		// label plus one char of rounding headroom. A full-budget chunk
		// spans at most 3-4 labels; the assembled-name tests below hold the
		// 253-char line with at least one char to spare everywhere.
		dataLabelDotSlack = 4
	)
	overhead := cidLabel + seqWidth + ackWidth + nonceWidth + smacLabel + cmdLabel + len(domain) + baseDots + dataLabelDotSlack
	overhead += reserve
	if tcp {
		overhead += len(gproxy.AxchgTCPMarker) + 1 // label + its join dot
	}
	available := dnsNameMax - overhead
	raw := (available * 5) / 8
	raw -= 16
	return raw
}

// hexWidth returns the number of hex digits needed to represent n (with
// n=0 counted as 1 digit). Used by the reader to predict the worst-case
// width of the next seq/nonce before computing the chunk budget. Hex is
// chosen over decimal because uint64 fits in 16 hex chars vs 20 decimal
// — that 8-char savings translates to ~5 bytes more plaintext per chunk
// at worst-case widths.
// nonceGuardExceeded returns true when the per-tunnel counters are close
// enough to overflowing the 32-bit budget assumption that we should tear
// the tunnel down rather than emit queries that overflow the 253-char
// QNAME limit. At 100K q/s × 96 workers this triggers after ~12 hours of
// continuous bulk on a single cid — well beyond realistic SOCKS5 session
// lengths but possible for long-running pipes.
//
// Exposed as a package-level helper so the exhaustion path can be
// exercised in unit tests without spinning up a full tunnel.
func nonceGuardExceeded(seq, currentNonce uint64, workers int) bool {
	return seq+1 > 0xFFFFFFFF || currentNonce+uint64(workers) > 0xFFFFFFFF
}

func hexWidth(n uint64) int {
	if n == 0 {
		return 1
	}
	w := 0
	for n > 0 {
		w++
		n >>= 4
	}
	return w
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}

// isExchangeDeadline reports a per-attempt exchange deadline: the socket
// deadline (net.Error) or the pool's own "udp/tcp exchange timeout" result.
// These are loss signals for the RTO estimator and the caller's retry budget —
// not socket failures, so transport pools must not silently spend a second
// deadline on them.
func isExchangeDeadline(err error) bool {
	return err != nil && (isTimeout(err) || strings.Contains(err.Error(), "exchange timeout"))
}

// --- DNS RPC wrappers ------------------------------------------------------

// b32 is the lowercase-alphabet base32 used to encode axchg ciphertext
// into DNS labels. Encoder outputs are already lowercase (no strings.ToLower
// copy needed); the matching decoder is dnshelpers.B32DecodeAny which
// accepts either case in case a resolver upper-cases labels in transit.
var b32 = dnshelpers.B32LowerNoPad

// agentPoll asks the server "any pending opens?". Returns (cid, target,
// nil) on a hit, ("", "", nil) on EMPTY, or an error.
func agentPoll(cfg config, resolver *txtResolver) (cid, target, pollID string, err error) {
	cid, target, pollID, _, err = agentPollVersioned(cfg, resolver)
	return cid, target, pollID, err
}

func agentPollVersioned(cfg config, resolver *txtResolver) (cid, target, pollID string, v2 bool, err error) {
	pollID, err = protocol.NewSID()
	if err != nil {
		return "", "", "", false, err
	}
	mode := cfg.protocolMode
	if mode == nil {
		mode = &atomic.Int32{}
	}
	args := []string{pollID, "v5"}
	if mode.Load() == agentProtocolV4 {
		args[1] = "v4"
	}
	if mode.Load() == agentProtocolV3 {
		args[1] = "v3"
	}
	if mode.Load() == agentProtocolV2 {
		args[1] = "v2"
	}
	if mode.Load() == agentProtocolLegacy {
		args = args[:1]
	}
	resp, err := resolver.queryNames(authenticatedNames(cfg, "apoll", args))
	if err != nil {
		return "", "", "", false, err
	}
	// Downgrade ladder: every marker an uncomprehending server answers
	// "ERR malformed" to gets retried with the next-older probe; the mode is
	// pinned per process so later polls skip straight to the winner. v5 adds
	// the adict transport to v4's compact wire, v4 the slot aliases (see
	// aopenReply), v3 the prefixed framing, v2/legacy the historical shapes.
	if len(args) == 2 && args[1] == "v5" && resp == "ERR malformed" {
		args[1] = "v4"
		resp, err = resolver.queryNames(authenticatedNames(cfg, "apoll", args))
		if err != nil {
			return "", "", "", false, err
		}
	}
	if len(args) == 2 && args[1] == "v4" && resp == "ERR malformed" {
		args[1] = "v3"
		resp, err = resolver.queryNames(authenticatedNames(cfg, "apoll", args))
		if err != nil {
			return "", "", "", false, err
		}
	}
	if len(args) == 2 && args[1] == "v3" && resp == "ERR malformed" {
		mode.Store(agentProtocolV2)
		args[1] = "v2"
		resp, err = resolver.queryNames(authenticatedNames(cfg, "apoll", args))
		if err != nil {
			return "", "", "", false, err
		}
	}
	if len(args) == 2 && args[1] == "v2" && resp == "ERR malformed" {
		mode.Store(agentProtocolLegacy)
		resp, err = resolver.queryNames(authenticatedNames(cfg, "apoll", args[:1]))
		if err != nil {
			return "", "", "", false, err
		}
	} else {
		// Prefix-based pinning: a probe answered with "V5 "/"V4 "/"V3 "
		// pins that mode (a peer answering with an OLDER prefix — mixed
		// fleet behind one resolver, replayed/interfered answer — pins the
		// older mode instead of rejecting the whole poll). v2/unprefixed
		// peers answer plain EMPTY/OPEN.
		switch {
		case strings.HasPrefix(resp, "V5 "):
			mode.Store(agentProtocolV5)
			resp = strings.TrimPrefix(resp, "V5 ")
		case strings.HasPrefix(resp, "V4 "):
			mode.Store(agentProtocolV4)
			resp = strings.TrimPrefix(resp, "V4 ")
		case strings.HasPrefix(resp, "V3 "):
			mode.Store(agentProtocolV3)
			resp = strings.TrimPrefix(resp, "V3 ")
		case len(args) == 2 && args[1] == "v2" && (resp == "EMPTY" || strings.HasPrefix(resp, "OPEN ")):
			mode.Store(agentProtocolV2)
		}
	}
	v2 = mode.Load() >= agentProtocolV2
	if resp == "EMPTY" {
		return "", "", "", v2, nil
	}
	if strings.HasPrefix(resp, "ERR ") {
		return "", "", "", v2, errors.New(resp)
	}
	if !strings.HasPrefix(resp, "OPEN ") {
		if resp == proxyDisabledResponse {
			return "", "", "", v2, fmt.Errorf("%w", errProxyDisabled)
		}
		return "", "", "", v2, fmt.Errorf("unexpected apoll response: %q", resp)
	}
	parts := strings.SplitN(resp[len("OPEN "):], " ", 2)
	if len(parts) != 2 {
		return "", "", "", v2, fmt.Errorf("malformed OPEN response: %q", resp)
	}
	cid = parts[0]
	if !gproxy.ValidCID(cid) {
		return "", "", "", v2, fmt.Errorf("bad cid in OPEN: %q", cid)
	}
	// Target is base32-encoded by the server; older servers send uppercase,
	// newer ones lowercase. dnshelpers.B32DecodeAny handles both without
	// paying a strings.ToUpper allocation on the common (lowercase) path.
	rawTarget, err := dnshelpers.B32DecodeAny(parts[1])
	if err != nil {
		return "", "", "", v2, fmt.Errorf("decode target: %w", err)
	}
	return cid, string(rawTarget), pollID, v2, nil
}

// exchangeResult captures what one axchg DNS round-trip yielded: the write
// side returned ACK <writeSeq>, and the read side returned either a chunk,
// EMPTY, or CLOSED. Pure-read axchgs leave writeSeq=0.
type exchangeResult struct {
	ackedWriteSeq uint64
	readData      []byte
	readSeq       uint64
	readClosed    bool
	readEmpty     bool
	// writeAccepted is true when the server echoed the run's ACK — the write
	// side of the round-trip landed. A "CLOSED" head leaves it false (the
	// lid is gone and accepted nothing), which is how the worker knows to
	// drop a multi-chunk job instead of pumping its remainder into a dead
	// tunnel.
	writeAccepted bool
}

// errExtraUnsupported is the silent-fallback signal of the C1 uplink: the
// peer (an older gdns2tcp) or the route (a forwarder that strips the
// ADDITIONAL section) could not carry a bundled write run — the server
// answers "ERR malformed" exactly like it did for any label-less write
// before C1. The worker pins the tunnel to classic per-chunk QNAME writes
// and re-sends the very same sealed chunks; the user never sees an error and
// the byte stream is untouched.
var errExtraUnsupported = errors.New("axchg ADDITIONAL uplink not preserved")

// openAxchgPayload runs the single DATA-payload verification chain: base64
// decode → AEAD open (server-to-client under the read seq's nonce) →
// decompress. BUG-5: extracted from agentExchangeJob so exchangeWithBudget
// can run the very same verification on every fully assembled multi-fragment
// window BEFORE returning it — that is what lets the PART fetch replace a
// corrupted sub-range in place instead of discovering corruption only here
// (after all fetch progress has been lost) and restarting at offset 0. Error
// text is preserved verbatim so existing log matchers keep working.
func (ts *tunnelSession) openAxchgPayload(parsedSeq uint64, b64 string) ([]byte, error) {
	ct, derr := base64.StdEncoding.DecodeString(b64)
	if derr != nil {
		return nil, fmt.Errorf("decode axchg payload: %w", derr)
	}
	// Open into a pooled dst buffer; compressor.Decode below returns
	// a fresh slice so `decompressed` doesn't reference the pool
	// buffer after Decode returns. defer ensures the buffer is
	// released on every return path (error, panic, or success)
	// with no chance of a double-put.
	ptBufPtr := gproxy.GetBuf(len(ct))
	defer gproxy.PutBuf(ptBufPtr)
	pt, oerr := gproxy.OpenChunkTo((*ptBufPtr)[:0], ts.aead, gproxy.DirServerToClient, parsedSeq, ct)
	if oerr != nil {
		return nil, fmt.Errorf("decrypt axchg payload: %w", oerr)
	}
	decompressed, derr := ts.codecNow().Decode(pt)
	if derr != nil {
		return nil, fmt.Errorf("decompress axchg payload: %w", derr)
	}
	return decompressed, nil
}

// agentExchange runs a single axchg DNS round-trip combining one awrite
// chunk (or none) with a fresh aread pull. Returns the parsed exchangeResult
// or an error; the caller decides what to retry. It is the single-chunk
// convenience wrapper around agentExchangeJob (pure reads pass writeSeq=0).
//
// Wire: cid . writeSeq . [writeChunks...] . [x-tcp] . readNonce . smac . axchg . <shard>
// shardAuthDomain picks which configured shard suffix ends the QNAME.
// HMAC/session MAC don't touch shardAuthDomain — they use ts.sessionKey
// derived from canonical (cfg.domain), so any shard is auth-equivalent.
func agentExchange(cfg config, resolver *txtResolver, ts *tunnelSession, cid string, writeSeq uint64, writeData []byte, shardAuthDomain string, cancel <-chan struct{}) (exchangeResult, error) {
	var job *awriteJob
	if writeSeq > 0 {
		job = &awriteJob{seqs: []uint64{writeSeq}, data: [][]byte{writeData}}
	}
	return agentExchangeJob(cfg, resolver, ts, cid, job, shardAuthDomain, cancel)
}

// agentExchangeJob is the full-duplex round-trip for one awrite run: the
// run's sealed chunks — an ADDITIONAL bundle while the tunnel uses the extra
// channel (C1), or one classic QNAME chunk — and one aread pull in the same
// round-trip. job == nil is a pure read. The server's "ACK <seq>" echo must
// carry the run's highest sequence number once every chunk is applied: the
// run is all-or-nothing per round-trip, and the echo is what advances the
// job cursor past the acknowledged chunks.
func agentExchangeJob(cfg config, resolver *txtResolver, ts *tunnelSession, cid string, job *awriteJob, shardAuthDomain string, cancel <-chan struct{}) (exchangeResult, error) {
	readNonce := ts.nextNonce()
	expectedAck := uint64(0)
	runLen := 0
	bundled_ := false
	var extra [][]byte
	args := make([]string, 0, 10)
	if job == nil {
		args = append(args, ts.wireID(cid), "0")
	} else {
		chunks, bundled := job.planRun(cfg, ts)
		bundled_ = bundled
		runLen = len(chunks)
		expectedAck = job.seqs[job.cursor+runLen-1]
		args = append(args, ts.wireID(cid), strconv.FormatUint(expectedAck, 16))
		if bundled_ {
			// Bundle presentation: no data labels in the QNAME (the server
			// reads the write ciphertexts from the ADDITIONAL record; an
			// older peer answers "ERR malformed" to this shape — that is the
			// downgrade ladder's signal). The record carries the chunks for
			// sequence numbers (expectedAck-runLen+1)..expectedAck in order,
			// so the ACK echo keeps one shape across both presentations.
			extra = chunks
		} else {
			// The base32 alphabet has no '.', so the encoded ciphertext is
			// chunked into ≤63-char labels without changing its value on the
			// server (joined back and decoded as one blob).
			args = append(args, codec.ChunkString(b32.EncodeToString(chunks[0]), 63)...)
		}
	}
	if cfg.tcp {
		args = append(args, gproxy.AxchgTCPMarker)
	}
	args = append(args, "a-"+strconv.FormatUint(ts.readAck.Load(), 16))
	args = append(args, strconv.FormatUint(readNonce, 16))
	args = append(args, protocol.SessionMAC(ts.sessionKey, "axchg", readNonce))
	// shardAuthDomain is pre-normalized by parseDomainCSV and "axchg"
	// is already lowercase — skip protocol.AuthDomain + strings.ToLower
	// per query. The shard varies per call (RR from workers/rotor);
	// HMAC/session MAC live in args and are unaffected by suffix choice.
	// A response timeout is ambiguous: the server may already have drained
	// a stream chunk. Keep the nonce and write sequence unchanged. V3 may
	// change the fragment budget/offset while fetching the same ciphertext.
	if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" && job != nil {
		fmt.Fprintf(os.Stderr, "run sent: seqs %x..%x runLen=%d bundled=%v\n", job.seqs[job.cursor], expectedAck, runLen, bundled_)
	}
	// BUG-5: pass the DATA-payload verification chain into the PART
	// assembler so every completed multi-fragment window is verified while
	// fetch state is still live; a failed window then gets targeted
	// sub-range re-fetch inside exchangeWithBudget instead of the old
	// discard-all-progress + restart-from-0 at this level.
	segs, err := exchangeWithBudget(cfg, resolver, cid, args, extra, shardAuthDomain, cancel, func(seq, payload string) error {
		parsedSeq, perr := strconv.ParseUint(seq, 16, 64)
		if perr != nil {
			return fmt.Errorf("malformed DATA seq: %w", perr)
		}
		_, verr := ts.openAxchgPayload(parsedSeq, payload)
		return verr
	})
	if err != nil {
		return exchangeResult{}, err
	}
	if len(segs) == 0 {
		return exchangeResult{}, errors.New("empty axchg response")
	}

	// First segment is "ACK <writeSeq>" or "ERR ..." / "CLOSED".
	head := segs[0]
	switch {
	case head == "CLOSED":
		if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" && job != nil {
			fmt.Fprintf(os.Stderr, "CLOSED head with in-flight write: seqs %x..%x cursor=%d\n", job.seqs[0], job.seqs[len(job.seqs)-1], job.cursor)
		}
		return exchangeResult{readClosed: true}, nil
	case head == "ERR seq":
		// Window refusal. A new server appends the resync hint as segment 2
		// ("SYNC <appliedHex>") so this answer tells us exactly how far the
		// stream is confirmed; older peers simply omit it.
		if len(segs) > 1 && strings.HasPrefix(segs[1], "SYNC ") {
			if applied, perr := strconv.ParseUint(strings.TrimPrefix(segs[1], "SYNC "), 16, 64); perr == nil {
				return exchangeResult{}, &seqResyncError{applied: applied}
			}
		}
		return exchangeResult{}, errServerSeq
	case head == "ERR malformed" && len(extra) > 0:
		// Silent downgrade (C1): the peer or the route cannot carry the
		// ADDITIONAL bundle. Nothing was applied (the server refuses a
		// label-less write it cannot read), so the very same sealed chunks
		// are safe to re-send in classic presentation.
		return exchangeResult{}, errExtraUnsupported
	case strings.HasPrefix(head, "ERR "):
		// The server reports every terminal per-stream state as an "ERR <x>"
		// head: "ERR write" (write to the operator socket failed — the
		// server already closed the connection), "ERR closed", "ERR auth",
		// "ERR malformed", ... Retry cannot heal these and the error text is
		// preserved verbatim for existing log matchers.
		return exchangeResult{}, &fatalAxchgError{msg: head}
	case strings.HasPrefix(head, "ACK "):
		acked, perr := strconv.ParseUint(strings.TrimPrefix(head, "ACK "), 16, 64)
		if perr != nil {
			return exchangeResult{}, fmt.Errorf("malformed ACK: %w", perr)
		}
		if acked != expectedAck {
			return exchangeResult{}, fmt.Errorf("axchg ACK mismatch: got %x want %x", acked, expectedAck)
		}

		if os.Getenv("GDNS2TCP_TEST_CLIENTLOG") != "" && job != nil {
			fmt.Fprintf(os.Stderr, "run acked: seqs %x..%x (cursor %d -> %d)\n", job.seqs[job.cursor], expectedAck, job.cursor, job.cursor+runLen)
		}
		if job != nil {
			job.cursor += runLen
		}
		if len(extra) > 0 {
			ts.noteExtraUplinkAck()
			cfg.metrics.extraUplinkBundleAck()
		}
		res := exchangeResult{ackedWriteSeq: acked, writeAccepted: true}
		if len(segs) < 2 {
			res.readEmpty = true
			return res, nil
		}
		readHead := segs[1]
		switch {
		case readHead == "EMPTY":
			res.readEmpty = true
			return res, nil
		case readHead == "CLOSED":
			res.readClosed = true
			return res, nil
		case strings.HasPrefix(readHead, "DATA "):
			parsedSeq, perr := strconv.ParseUint(strings.TrimPrefix(readHead, "DATA "), 16, 64)
			if perr != nil {
				return exchangeResult{}, fmt.Errorf("malformed DATA seq: %w", perr)
			}
			b64 := strings.Join(segs[2:], "")
			decompressed, derr := ts.openAxchgPayload(parsedSeq, b64)
			if derr != nil {
				return exchangeResult{}, derr
			}
			res.readData = decompressed
			res.readSeq = parsedSeq
			return res, nil
		default:
			return exchangeResult{}, fmt.Errorf("unexpected axchg read head: %q", readHead)
		}
	default:
		return exchangeResult{}, fmt.Errorf("unexpected axchg head: %q", head)
	}
}

// agentOpen confirms a modern apoll lease after the local target dial.  The
// request is naturally idempotent: retries carry the same cid/poll ID/status.
func agentOpen(cfg config, resolver *txtResolver, cid, pollID, status string) (string, error) {
	return agentOpenUntil(cfg, resolver, cid, pollID, status, time.Time{})
}

// agentOpenUntil performs the aopen handshake and returns the compact-wire
// (v4) slot alias the server assigned in its reply ("" when none was
// requested or granted — the caller keeps addressing the tunnel by cid).
//
// Wire: cid . pollID . status [. v4] . <ts> . <token> . aopen . <domain>
// The optional trailing "v4" label asks the server for a slot; older servers
// never receive it (the protocolMode ladder only lands on V4 after seeing a
// "V4 " apoll ack).
func agentOpenUntil(cfg config, resolver *txtResolver, cid, pollID, status string, deadline time.Time) (string, error) {
	if pollID == "" {
		return "", nil
	}
	args := []string{cid, pollID, status}
	if cfg.protocolMode != nil {
		switch mode := cfg.protocolMode.Load(); mode {
		case agentProtocolV5:
			args = append(args, "v5")
		case agentProtocolV4:
			args = append(args, "v4")
		}
	}
	resp, err := resolver.queryNamesUntil(authenticatedNames(cfg, "aopen", args), deadline)
	if err != nil {
		return "", err
	}
	resp = strings.TrimSpace(resp)
	if resp == "OK" {
		return "", nil
	}
	if strings.HasPrefix(resp, "OK ") {
		slot := strings.TrimSpace(strings.TrimPrefix(resp, "OK "))
		if gproxy.ValidWireSlot(slot) {
			return slot, nil
		}
		return "", fmt.Errorf("unexpected aopen slot: %q", resp)
	}
	return "", fmt.Errorf("unexpected aopen response: %q", resp)
}

func agentStatus(cfg config, resolver *txtResolver, cid, pollID string) (string, error) {
	return agentStatusUntil(cfg, resolver, cid, pollID, time.Time{})
}

func agentStatusUntil(cfg config, resolver *txtResolver, cid, pollID string, deadline time.Time) (string, error) {
	resp, err := resolver.queryNamesUntil(authenticatedNames(cfg, "astatus", []string{cid, pollID}), deadline)
	if err != nil {
		return "", err
	}
	switch resp {
	case "PENDING", "OPEN", "CLOSED":
		return resp, nil
	default:
		return "", fmt.Errorf("unexpected astatus response: %q", resp)
	}
}

// confirmAgentOpen keeps an already-dialled target alive while resolving an
// ambiguous aopen response. Repeating the same cid/pollID/status is
// idempotent; only an explicit OPEN allows tunnel traffic to start. Returns
// the compact-wire slot alias when the v4 handshake granted one.
func confirmAgentOpen(cfg config, resolver *txtResolver, cid, pollID, status string, v2 bool) (string, error) {
	if !v2 {
		return agentOpen(cfg, resolver, cid, pollID, status)
	}
	return confirmAgentOpenUntil(cfg, resolver, cid, pollID, status, time.Now().Add(15*time.Second))
}

func confirmAgentOpenUntil(cfg config, resolver *txtResolver, cid, pollID, status string, deadline time.Time) (string, error) {
	var lastErr error
	for {
		if slot, err := agentOpenUntil(cfg, resolver, cid, pollID, status, deadline); err == nil {
			return slot, nil
		} else if isFatalAxchgError(err) {
			return "", err
		} else {
			lastErr = err
		}
		state, err := agentStatusUntil(cfg, resolver, cid, pollID, deadline)
		if err == nil {
			switch state {
			case "OPEN":
				if status == "ok" {
					// Ambiguity resolved via astatus: no slot in that reply,
					// the tunnel keeps its full-cid wire shape.
					return "", nil
				}
				return "", fmt.Errorf("aopen status mismatch: server reports OPEN after %s", status)
			case "CLOSED":
				if status != "ok" {
					return "", nil
				}
				return "", fmt.Errorf("aopen closed before confirmation: %w", lastErr)
			}
		} else if isFatalAxchgError(err) {
			return "", err
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			return "", fmt.Errorf("aopen confirmation deadline: %w", lastErr)
		}
		delay := retryBackoff
		if remaining := time.Until(deadline); delay > remaining {
			delay = remaining
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
}

// agentClose tells the server we're done with cid. The MAC binds the nonce
// so a replay can't free new state; the server treats unknown-cid as a
// successful no-op so retries on DNS timeout are safe.
//
// Wire: cid . nonce . smac . aclose . <shard>
// Shard suffix is picked round-robin from cfg.shardRotor (aclose isn't
// worker-local so there's no per-worker cursor). Session MAC lives in
// args and is unaffected by suffix choice.
func agentClose(cfg config, resolver *txtResolver, ts *tunnelSession, cid string) error {
	nonce := ts.nextNonce()
	args := []string{
		ts.wireID(cid),
		strconv.FormatUint(nonce, 16),
		protocol.SessionMAC(ts.sessionKey, "aclose", nonce),
	}
	domains := cfg.retryShardAuthDomains()
	names := make([]string, len(domains))
	for i, domain := range domains {
		names[i] = protocol.JoinNameFast(domain, "aclose", args)
	}
	_, err := resolver.queryNames(names)
	return err
}

// --- Authenticated name builder (used only by apoll, which has no cid yet) -

// authenticatedName builds an apoll-style QNAME. canonicalDomain drives
// the HMAC (the server verifies against its canonical -domain too), and
// shardAuthDomain picks which shard suffix ends the QNAME. For single-
// domain configs the two are equivalent. `command` must already be
// lowercase — JoinNameFast's contract.
func authenticatedName(secret, canonicalDomain, shardAuthDomain, command string, args []string) string {
	ts := protocol.CurrentTimestamp(time.Now())
	token := protocol.AuthToken(secret, canonicalDomain, command, ts, args)
	labels := make([]string, 0, len(args)+3)
	labels = append(labels, args...)
	labels = append(labels, ts, token)
	return protocol.JoinNameFast(shardAuthDomain, command, labels)
}

func authenticatedNames(cfg config, command string, args []string) []string {
	timestamp := protocol.CurrentTimestamp(time.Now())
	token := protocol.AuthToken(cfg.pass, cfg.domain, command, timestamp, args)
	labels := make([]string, 0, len(args)+2)
	labels = append(labels, args...)
	labels = append(labels, timestamp, token)
	domains := cfg.retryShardAuthDomains()
	names := make([]string, len(domains))
	for i, domain := range domains {
		names[i] = protocol.JoinNameFast(domain, command, labels)
	}
	return names
}
