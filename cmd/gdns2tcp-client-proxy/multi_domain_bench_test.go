package main

import (
	"bytes"
	"fmt"
	stdlog "log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/dnsserver"
	"gdns2tcp/internal/protocol"
	"io"

	"github.com/miekg/dns"
)

// startEmbeddedServerDomain is a startEmbeddedServer clone that lets
// the caller pick the -domain (CSV-capable). Kept in a bench-only file
// so the main test suite's fixed "files.test" behaviour is unchanged.
func startEmbeddedServerDomain(t *testing.T, domain string) (dnsIP, dnsPort, socksAddr, secret string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	secret = "bench-secret"
	srv, err := dnsserver.New(dnsserver.Config{
		Domain:           domain,
		Secret:           secret,
		DataDir:          t.TempDir(),
		AllowList:        true,
		MaxUploadBytes:   dnsserver.DefaultMaxUploadBytes,
		MaxDownloadBytes: dnsserver.DefaultMaxDownloadBytes,
		AllowProxy:       true,
		ProxyMaxConn:     8,
		ProxyBufBytes:    64 * 1024,
		Logger:           stdlog.New(io.Discard, "", 0),
	})
	if err != nil {
		_ = pc.Close()
		_ = socksLn.Close()
		t.Fatal(err)
	}
	dnsSrv := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: srv}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsSrv.Shutdown() })

	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go srv.HandleSOCKS5OperatorForTest(c)
		}
	}()
	t.Cleanup(func() { _ = socksLn.Close(); srv.Shutdown() })

	addr := pc.LocalAddr().(*net.UDPAddr)
	return "127.0.0.1", strconv.Itoa(addr.Port), socksLn.Addr().String(), secret
}

// warmUpBytes is the size of the priming echo round-trip performed
// before the timed bulk transfer. Small enough to be negligible,
// large enough to put the chunk pipeline in steady state.
const warmUpBytes = 4 * 1024

// runBulkOnce spins up a fresh embedded server+agent for `csvDomain`,
// pushes `payloadSize` bytes through the echo tunnel, tears everything
// down, and returns wall-clock duration for the bulk transfer only
// (setup and the priming round-trip are excluded). Consistent with
// testBulkEcho's happy-path structure.
//
// The caller should invoke this with a per-run *testing.T (e.g. inside
// t.Run) so the server/agent cleanups registered here fire before the
// next measurement; leaving earlier runs' servers and poll loops alive
// through the whole test makes later samples systematically slower.
func runBulkOnce(t *testing.T, csvDomain string, payloadSize int) time.Duration {
	t.Helper()
	dnsIP, dnsPort, socksAddr, secret := startEmbeddedServerDomain(t, csvDomain)
	upstream := echoUpstream(t)

	canonical, shardDomains, shardAuthDomains, longest, err := protocol.ParseDomainCSV(csvDomain)
	if err != nil {
		t.Fatal(err)
	}
	agentCfg := config{
		domain:           canonical,
		shardDomains:     shardDomains,
		shardAuthDomains: shardAuthDomains,
		shardLongest:     longest,
		shardRotor:       new(atomic.Uint64),
		pass:             secret,
		dnsServer:        dnsIP,
		dnsPort:          dnsPort,
		tcp:              false,
		pollMin:          2 * time.Millisecond,
		pollMax:          20 * time.Millisecond,
		maxConn:          4,
		retries:          3,
		targetTimeout:    2 * time.Second,
	}
	_ = startTestAgent(t, agentCfg)

	op := socks5Connect(t, socksAddr, secret, upstream)
	defer op.Close()

	// Prime the data path with one small echo round-trip and wait for
	// it to return before starting the clock. This synchronises on the
	// tunnel being live (chunk pipeline, buffers and goroutines all
	// scheduled, first DNS exchanges completed) instead of folding
	// first-flight latency and scheduler wakeup stalls — both pure
	// noise between two equivalent configs — into the timed sample.
	warm := make([]byte, warmUpBytes)
	for i := range warm {
		warm[i] = byte(i*13 + 5)
	}
	_ = op.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := op.Write(warm); err != nil {
		t.Fatalf("warm-up write (%s): %v", csvDomain, err)
	}
	warmGot := make([]byte, warmUpBytes)
	if _, err := io.ReadFull(op, warmGot); err != nil {
		t.Fatalf("warm-up echo (%s): %v", csvDomain, err)
	}
	if !bytes.Equal(warmGot, warm) {
		t.Fatalf("warm-up payload mismatch on %s", csvDomain)
	}

	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i*7 ^ (i >> 8))
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := op.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, payloadSize)
	_ = op.SetReadDeadline(time.Now().Add(120 * time.Second))

	start := time.Now()
	if _, err := io.ReadFull(op, got); err != nil {
		t.Fatalf("read echo (%s): %v", csvDomain, err)
	}
	elapsed := time.Since(start)

	if err := <-writeErr; err != nil {
		t.Fatalf("write payload (%s): %v", csvDomain, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch on %s", csvDomain)
	}
	return elapsed
}

// TestMultiDomainLocalPerformance is a repeatable head-to-head between
// single-domain and 3-domain configs. Local benches will NOT show the
// throughput win real-world sharding delivers — that gain comes from
// dodging per-zone resolver rate-limits, which don't exist when the
// client talks straight to a loopback server. The point of this test
// is to prove the atomic rotor doesn't cause a regression: multi-
// domain must land within 30% of single-domain wall clock.
//
// Determinism notes (this test was previously flaky):
//   - Every measurement runs inside a per-run subtest so its embedded
//     server, agent, echo upstream and temp dir are torn down before
//     the next measurement starts. With the cleanups registered on the
//     parent test, every earlier run's DNS server and 5 ms agent poll
//     loop stayed alive for the whole test and background load grew
//     monotonically with the run index, biasing whichever config ran
//     later.
//   - The run order within each pair alternates (single-first,
//     multi-first, ...) so wall-clock drift inside a pair cannot
//     systematically penalise one config.
//   - The verdict is the median of the per-pair ratios, so a single
//     scheduler stall cannot flip it, while a real systematic ≥30%
//     regression from the rotor shows up in every pair and still
//     fails the test. One unmeasured warm-up pair absorbs lazy-init
//     costs so the first measured pair is representative.
//
// Skipped with -short; run with
// `go test -run TestMultiDomainLocalPerformance`.
func TestMultiDomainLocalPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("integration bench; run with -run TestMultiDomainLocalPerformance")
	}
	const runs = 5
	const payload = 1 * 1024 * 1024 // 1 MB — keeps each run fast

	const singleDomain = "files.test"
	const multiDomain = "files.test,files1.test,files2.test"

	singleTimings := make([]time.Duration, 0, runs)
	multiTimings := make([]time.Duration, 0, runs)

	// measure runs runBulkOnce inside its own subtest so t.Cleanup
	// tears down that run's server/agent/echo before the next one, and
	// records the wall-clock sample only on success.
	measure := func(name, csvDomain string, dst *[]time.Duration) {
		t.Run(name, func(t *testing.T) {
			*dst = append(*dst, runBulkOnce(t, csvDomain, payload))
		})
	}

	// Untimed warm-up pair absorbs one-off lazy-init costs (goroutine
	// pools, DNS packing tables, first GC) so the first measured pair
	// is not unrepresentative. The samples are discarded below.
	measure("warmup/single", singleDomain, &singleTimings)
	measure("warmup/multi", multiDomain, &multiTimings)
	singleTimings = singleTimings[:0]
	multiTimings = multiTimings[:0]

	// Interleave the runs so any drift over wall-clock time (CPU
	// throttling, background pressure) hits both configs equally, and
	// alternate which config runs first so monotone drift within one
	// pair cannot systematically penalise one side.
	for i := 0; i < runs; i++ {
		if i%2 == 0 {
			measure(fmt.Sprintf("pair%d/single-first/single", i+1), singleDomain, &singleTimings)
			measure(fmt.Sprintf("pair%d/single-first/multi", i+1), multiDomain, &multiTimings)
		} else {
			measure(fmt.Sprintf("pair%d/multi-first/multi", i+1), multiDomain, &multiTimings)
			measure(fmt.Sprintf("pair%d/multi-first/single", i+1), singleDomain, &singleTimings)
		}
		if t.Failed() {
			t.Fatalf("measurement pair %d failed; aborting before summary", i+1)
		}
		t.Logf("run %d: single=%s multi=%s", i+1, singleTimings[i], multiTimings[i])
	}

	singleAvg := avg(singleTimings)
	multiAvg := avg(multiTimings)
	ratios := make([]float64, runs)
	for i := range ratios {
		ratios[i] = float64(multiTimings[i]) / float64(singleTimings[i])
	}
	meanRatio := float64(multiAvg) / float64(singleAvg)
	medRatio := medianRatio(ratios)

	ratioStrs := make([]string, runs)
	for i, r := range ratios {
		ratioStrs[i] = strconv.FormatFloat(r, 'f', 3, 64)
	}
	t.Logf("=== summary (%d runs, %d bytes) ===", runs, payload)
	t.Logf("single-domain avg: %s (%s)", singleAvg, throughput(singleAvg, payload))
	t.Logf("multi-domain  avg: %s (%s)", multiAvg, throughput(multiAvg, payload))
	t.Logf("per-pair multi/single ratios: %s", strings.Join(ratioStrs, " "))
	t.Logf("multi/single ratio (mean-of-avgs): %.3f, (median-of-pairs): %.3f", meanRatio, medRatio)

	// Guard against a real regression from the atomic rotor. Loopback
	// atomic.Add is ~10 ns, so multi should be within noise of single;
	// a median paired ratio >30% would signal contention we didn't
	// expect. The threshold is unchanged — only the statistic is
	// robust: noise adds time to one sample and can spike an
	// arithmetic mean, but it cannot push a genuine ≥30% regression
	// out of the median of five paired samples.
	if medRatio > 1.3 {
		t.Errorf("multi-domain median paired ratio %.3f more than 30%% slower than single (avg single=%s multi=%s) — atomic rotor may be contending", medRatio, singleAvg, multiAvg)
	}
}

func avg(ts []time.Duration) time.Duration {
	if len(ts) == 0 {
		return 0
	}
	var sum time.Duration
	for _, t := range ts {
		sum += t
	}
	return sum / time.Duration(len(ts))
}

// medianRatio returns the median of rs (sorting a copy).
func medianRatio(rs []float64) float64 {
	if len(rs) == 0 {
		return 0
	}
	s := append([]float64(nil), rs...)
	sort.Float64s(s)
	mid := len(s) / 2
	if len(s)%2 == 1 {
		return s[mid]
	}
	return (s[mid-1] + s[mid]) / 2
}

func throughput(d time.Duration, bytes int) string {
	if d <= 0 {
		return "∞ B/s"
	}
	mbps := float64(bytes) / d.Seconds() / (1024 * 1024)
	var b strings.Builder
	b.WriteString(strconv.FormatFloat(mbps, 'f', 2, 64))
	b.WriteString(" MB/s")
	return b.String()
}
