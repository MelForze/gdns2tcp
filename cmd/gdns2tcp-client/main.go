package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gdns2tcp/internal/clihelp"
	"gdns2tcp/internal/codec"
	secure "gdns2tcp/internal/crypto"
	"gdns2tcp/internal/protocol"
)

const defaultDNSPort = "53"
const defaultMaxDownloadBytes int64 = 256 << 20

const (
	defaultResumeCacheBytes = int64(1 << 30)
	defaultResumeCacheTTL   = 7 * 24 * time.Hour
)

const (
	// defaultChunkSize is the default and maximum encoded upload chunk size
	// (in characters) the client will attempt before measuring against the
	// 253-char DNS name limit. Independent from the server's artifact chunking.
	defaultChunkSize           = 180
	minChunkSize               = 32
	retryBackoff               = 250 * time.Millisecond
	defaultDownloadParallelism = 64
	maxDownloadParallelism     = 128
	// uploadIndexPlaceholderWidth is the number of decimal digits reserved
	// when effectiveUploadChunkSize probes the QNAME budget. Must be at
	// least large enough to hold strconv.Itoa(server.maxTransferChunks-1)
	// on the wire, otherwise uploads whose real chunkCount exceeds
	// 10^placeholder crash mid-transfer when a per-chunk `len(name) > 253`
	// guard aborts. Server limit is currently 2_000_000, i.e. 7 digits;
	// budget 8 for headroom in case the server bumps it.
	uploadIndexPlaceholderWidth = 8
	// defaultDownloadBatch is the number of chunks bundled into a single TXT
	// response when using the batched download endpoint. 14 keeps the entire
	// response (~3.5 KB plus headers) safely under the EDNS0 4096-byte UDP
	// buffer across the full range of supported domain lengths.
	defaultDownloadBatch = 14
	maxDownloadBatch     = 32
	progressBarWidth     = 25
)

type config struct {
	// domain is the canonical domain used for HMAC. For single-domain
	// configs it also equals the QNAME suffix. For CSV configs it is
	// the first entry.
	domain string
	// shardDomains / shardAuthDomains / shardLongest / shardRotor
	// mirror the agent's fanout state. QNAMEs rotate through the
	// shards round-robin per DNS query (parallel download workers
	// share the atomic counter).
	shardDomains     []string
	shardAuthDomains []string
	shardLongest     string
	shardRotor       *atomic.Uint64
	domainErr        error

	mode              string
	pass              string
	inFile            string
	outFile           string
	filename          string
	dnsServer         string
	dnsPort           string
	chunkSize         int
	retries           int
	maxDownloadBytes  int64
	tcp               bool
	udpOnly           bool
	noProgressTimeout time.Duration
	parallelism       int
	batch             int
	noResume          bool
	cacheDir          string
	modeCount         int

	listMode     bool
	uploadFile   string
	downloadFile string
	testMode     bool
}

type txtResolver struct {
	server  string
	port    string
	retries int
	useTCP  bool
	udpOnly bool
	timeout time.Duration

	poolMu  sync.Mutex
	closed  bool
	tcpPool *tcpPool
	udpPool *udpPool
}

var errResolverClosed = errors.New("DNS resolver closed")

func (r *txtResolver) close() {
	if r == nil {
		return
	}
	r.poolMu.Lock()
	if r.closed {
		r.poolMu.Unlock()
		return
	}
	r.closed = true
	pool := r.tcpPool
	r.tcpPool = nil
	upool := r.udpPool
	r.udpPool = nil
	r.poolMu.Unlock()
	if pool != nil {
		pool.close()
	}
	if upool != nil {
		upool.close()
	}
}

func (r *txtResolver) isClosed() bool {
	r.poolMu.Lock()
	closed := r.closed
	r.poolMu.Unlock()
	return closed
}

type progressBar struct {
	label   string
	total   int
	perStep int
	start   time.Time
	mu      sync.Mutex
	last    int
}

func newProgressBar(label string, total, perStep int) *progressBar {
	return &progressBar{label: label, total: total, perStep: perStep, start: time.Now()}
}

func (pb *progressBar) render(done int) {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if done < pb.last {
		return
	}
	pb.last = done
	pct := 0
	if pb.total > 0 {
		pct = done * 100 / pb.total
	}
	filled := progressBarWidth * pct / 100
	var bar string
	switch {
	case done >= pb.total:
		bar = strings.Repeat("=", progressBarWidth)
	case filled == 0:
		bar = ">" + strings.Repeat(" ", progressBarWidth-1)
	default:
		bar = strings.Repeat("=", filled) + ">" + strings.Repeat(" ", progressBarWidth-filled-1)
	}
	elapsed := time.Since(pb.start).Seconds()
	suffix := ""
	if elapsed > 0.5 && done > 0 {
		bps := float64(done) * float64(pb.perStep) / elapsed
		suffix = "  " + formatBPS(bps)
		if done < pb.total && bps > 0 {
			rem := float64(pb.total-done) * float64(pb.perStep) / bps
			suffix += "  ETA " + formatETA(time.Duration(rem*float64(time.Second)))
		}
	}
	fmt.Printf("\r%-12s [%s] %d/%d%s", pb.label, bar, done, pb.total, suffix)
}

func (pb *progressBar) finish(done int) {
	pb.render(done)
	fmt.Println()
}

func formatBPS(bps float64) string {
	const (
		kb = 1024
		mb = 1024 * kb
	)
	switch {
	case bps >= mb:
		return fmt.Sprintf("%.1f MB/s", bps/mb)
	case bps >= kb:
		return fmt.Sprintf("%.1f KB/s", bps/kb)
	default:
		return fmt.Sprintf("%.0f B/s", bps)
	}
}

func formatETA(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh%02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// validateConfig checks that the flags required for the requested mode are
// present. It is called once by run() before any network activity, so the
// user receives a clear error message without waiting for DNS.
func validateConfig(cfg config) error {
	if cfg.noProgressTimeout < 0 {
		return errors.New("no-progress timeout must be positive")
	}
	if cfg.tcp && cfg.udpOnly {
		return errors.New("-tcp and -udp-only cannot be combined")
	}
	if cfg.domainErr != nil {
		return cfg.domainErr
	}
	if cfg.domain == "" {
		return errors.New("domain is required")
	}
	if cfg.modeCount > 1 {
		return errors.New("choose exactly one mode: --list, --upload <file>, --download <file>, or --test")
	}
	if cfg.mode == "" {
		return errors.New("specify --list, --upload <file>, --download <file>, or --test")
	}
	switch cfg.mode {
	case "list", "upload", "download":
		if cfg.pass == "" {
			return errors.New("password is required")
		}
	}
	switch cfg.mode {
	case "upload":
		if strings.TrimSpace(cfg.inFile) == "" {
			return errors.New("input file is required")
		}
	case "download":
		if strings.TrimSpace(cfg.filename) == "" {
			return errors.New("filename is required for download")
		}
	}
	return nil
}

func run() error {
	cfg := parseFlags()
	return runClient(cfg)
}

func runClient(cfg config) error {
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if cfg.tcp && cfg.udpOnly {
		return errors.New("-tcp and -udp-only cannot be combined")
	}
	if (cfg.tcp || cfg.udpOnly) && cfg.dnsServer == "" {
		server, err := systemResolverAddress()
		if err != nil {
			return fmt.Errorf("selected transport needs a discoverable system DNS server; pass -dns-server explicitly: %w", err)
		}
		cfg.dnsServer = server
	}
	if cfg.dnsServer != "" {
		fmt.Printf("using DNS server %s:%s\n", cfg.dnsServer, cfg.dnsPort)
	}
	resolver := &txtResolver{
		server:  cfg.dnsServer,
		port:    cfg.dnsPort,
		retries: cfg.retries,
		useTCP:  cfg.tcp,
		udpOnly: cfg.udpOnly,
		timeout: 5 * time.Second,
	}
	defer func() { resolver.close() }()
	encoding, probeErr := testConnectionSharded(resolver, cfg)
	if !cfg.tcp && !cfg.udpOnly && errors.Is(probeErr, errDNSResponseTruncated) {
		server := cfg.dnsServer
		if strings.TrimSpace(server) == "" {
			var err error
			server, err = systemResolverAddress()
			if err != nil {
				return fmt.Errorf("UDP DNS was truncated and TCP resolver discovery failed: %w", err)
			}
		}
		resolver.close()
		cfg.tcp = true
		cfg.dnsServer = server
		resolver = &txtResolver{server: server, port: cfg.dnsPort, retries: cfg.retries, useTCP: true, timeout: 5 * time.Second}
		encoding, probeErr = testConnectionSharded(resolver, cfg)
		if probeErr == nil {
			fmt.Printf("DNS probe was truncated over UDP; promoted transfer transport to TCP\n")
		}
	}
	if probeErr != nil {
		return probeErr
	}

	switch strings.ToLower(cfg.mode) {
	case "test":
		fmt.Printf("server selected %s upload encoding\n", encoding)
		if strings.TrimSpace(cfg.pass) != "" {
			// The encoding probe is deliberately unauthenticated so a fresh
			// host can probe before it has the shared secret — which means
			// -test cannot catch a mistyped password. Say so explicitly:
			// a green -test against a wrong -password otherwise reads as
			// credential validation and surfaces as "Authentication failed."
			// on the first authenticated command instead.
			fmt.Println("note: -test does not validate the password; run -list to verify credentials")
		}
	case "list":
		return listFiles(resolver, cfg)
	case "upload":
		return uploadFile(resolver, cfg)
	case "download":
		return downloadFile(resolver, cfg)
	default:
		return fmt.Errorf("unsupported mode %q; use test, list, upload, or download", cfg.mode)
	}
	return nil
}

func parseFlags() config {
	cfg := config{}
	installUsage()
	flag.StringVar(&cfg.domain, "domain", "", "authoritative gdns2tcp domain. Accepts a single name or CSV list (a.com,b.com,c.com) — the first is used as the canonical HMAC domain, all are rotated round-robin as QNAME suffixes to spread load across resolver per-zone rate-limits.")
	flag.StringVar(&cfg.domain, "d", "", "short alias for -domain")
	flag.StringVar(&cfg.pass, "password", "", "shared encryption secret")
	flag.StringVar(&cfg.pass, "p", "", "short alias for -password")
	flag.StringVar(&cfg.pass, "pass", "", "deprecated alias for -password")
	flag.BoolVar(&cfg.listMode, "list", false, "list files on the server")
	flag.StringVar(&cfg.uploadFile, "upload", "", "local file to upload")
	flag.StringVar(&cfg.uploadFile, "in", "", "deprecated alias for -upload")
	flag.StringVar(&cfg.downloadFile, "download", "", "remote filename to download")
	flag.StringVar(&cfg.downloadFile, "filename", "", "deprecated alias for -download")
	flag.BoolVar(&cfg.testMode, "test", false, "test connection to the server")
	flag.StringVar(&cfg.outFile, "out", "", "local output file for downloads")
	flag.StringVar(&cfg.dnsServer, "dns-server", "", "DNS server address; empty uses the system resolver")
	flag.StringVar(&cfg.dnsServer, "ds", "", "short alias for -dns-server")
	flag.StringVar(&cfg.dnsPort, "dns-port", defaultDNSPort, "DNS server port; defaults to 53")
	flag.StringVar(&cfg.dnsPort, "dp", defaultDNSPort, "short alias for -dns-port")
	flag.IntVar(&cfg.chunkSize, "chunk-size", defaultChunkSize, "maximum encoded upload chunk size")
	flag.IntVar(&cfg.retries, "retries", 3, "DNS query attempts before failing")
	flag.Int64Var(&cfg.maxDownloadBytes, "max-download-bytes", defaultMaxDownloadBytes, "maximum decompressed download size")
	flag.BoolVar(&cfg.tcp, "tcp", false, "use TCP instead of UDP for DNS queries")
	flag.BoolVar(&cfg.udpOnly, "udp-only", false, "use UDP without automatic TCP fallback")
	flag.DurationVar(&cfg.noProgressTimeout, "no-progress-timeout", 60*time.Second, "abort download after this long without verified payload progress")
	flag.IntVar(&cfg.parallelism, "parallelism", defaultDownloadParallelism, "maximum concurrent DNS queries during download and upload (1-128; downloads adapt to path conditions)")
	flag.IntVar(&cfg.batch, "batch", defaultDownloadBatch, "chunks per DNS response when downloading (1-32; 1 disables batching)")
	flag.BoolVar(&cfg.noResume, "no-resume", false, "disable resume from local cache and always fetch all chunks")
	flag.StringVar(&cfg.cacheDir, "cache-dir", "", "download resume cache directory (default: OS user cache)")
	flag.Parse()

	cfg.domain, cfg.shardDomains, cfg.shardAuthDomains, cfg.shardLongest, cfg.domainErr = protocol.ParseDomainCSV(cfg.domain)
	cfg.shardRotor = new(atomic.Uint64)

	if cfg.listMode {
		cfg.modeCount++
	}
	if cfg.uploadFile != "" {
		cfg.modeCount++
	}
	if cfg.downloadFile != "" {
		cfg.modeCount++
	}
	if cfg.testMode {
		cfg.modeCount++
	}

	switch {
	case cfg.listMode:
		cfg.mode = "list"
	case cfg.uploadFile != "":
		cfg.mode = "upload"
		cfg.inFile = cfg.uploadFile
	case cfg.downloadFile != "":
		cfg.mode = "download"
		cfg.filename = cfg.downloadFile
	case cfg.testMode:
		cfg.mode = "test"
	}

	cfg.dnsPort = strings.TrimSpace(cfg.dnsPort)
	if cfg.dnsPort == "" {
		cfg.dnsPort = defaultDNSPort
	}
	if cfg.maxDownloadBytes <= 0 {
		cfg.maxDownloadBytes = defaultMaxDownloadBytes
	}
	if cfg.parallelism < 1 {
		cfg.parallelism = defaultDownloadParallelism
	}
	if cfg.parallelism > maxDownloadParallelism {
		cfg.parallelism = maxDownloadParallelism
	}
	if cfg.batch < 1 {
		cfg.batch = defaultDownloadBatch
	}
	if cfg.batch > maxDownloadBatch {
		cfg.batch = maxDownloadBatch
	}
	if !cfg.noResume && cfg.cacheDir == "" {
		cfg.cacheDir = defaultResumeRoot()
	}
	return cfg
}

func installUsage() {
	program := filepath.Base(os.Args[0])
	flag.CommandLine.Usage = func() {
		clihelp.Print(flag.CommandLine.Output(), program,
			"-domain <zone> <mode> [options]",
			[]string{
				fmt.Sprintf("%s -domain files.example.com -test -dns-server 203.0.113.10", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -list", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -upload ./payload.bin", program),
				fmt.Sprintf("%s -domain files.example.com -password \"$GDNS_PASS\" -download payload.bin -out ./payload.bin", program),
			},
			[]clihelp.Group{
				{
					Title: "Connection and authentication",
					Flags: []clihelp.Flag{
						{Names: "-domain, -d <zone>", Description: "authoritative gdns2tcp zone; CSV enables shard fan-out, first zone is canonical"},
						{Names: "-password, -p <secret>", Description: "shared secret; required for list, upload and download"},
					},
				},
				{
					Title: "Mode: choose exactly one",
					Flags: []clihelp.Flag{
						{Names: "-test", Description: "probe server DNS protocol support; no file transfer"},
						{Names: "-list", Description: "list files available on the server"},
						{Names: "-upload <path>", Description: "upload a local file to the server"},
						{Names: "-download <name>", Description: "download a remote filename from the server"},
					},
				},
				{
					Title: "DNS transport",
					Flags: []clihelp.Flag{
						{Names: "-dns-server, -ds <ip>", Description: "DNS server address; empty uses the system resolver"},
						{Names: "-dns-port, -dp <port>", Description: "DNS server port (default " + defaultDNSPort + ")"},
						{Names: "-tcp", Description: "use TCP instead of UDP for DNS queries"},
						{Names: "-udp-only", Description: "use UDP without automatic TCP fallback; cannot combine with -tcp"},
						{Names: "-retries <n>", Description: "DNS query attempts before failing (default 3)"},
					},
				},
				{
					Title: "Upload options",
					Flags: []clihelp.Flag{
						{Names: "-chunk-size <n>", Description: fmt.Sprintf("maximum encoded upload chunk size (default %d)", defaultChunkSize)},
					},
				},
				{
					Title: "Download options",
					Flags: []clihelp.Flag{
						{Names: "-out <path>", Description: "local output path; default is the remote filename"},
						{Names: "-max-download-bytes <n>", Description: fmt.Sprintf("maximum decompressed download size (default %d)", defaultMaxDownloadBytes)},
						{Names: "-parallelism <n>", Description: fmt.Sprintf("maximum concurrent DNS queries for download and upload, 1-%d; downloads adapt to path conditions (default %d)", maxDownloadParallelism, defaultDownloadParallelism)},
						{Names: "-batch <n>", Description: fmt.Sprintf("maximum chunks per download DNS response, 1-%d; UDP shrinks on size failures (default %d)", maxDownloadBatch, defaultDownloadBatch)},
						{Names: "-no-progress-timeout <duration>", Description: "download timeout without verified payload progress (default 60s)"},
						{Names: "-no-resume", Description: "ignore local resume cache and fetch all chunks again"},
						{Names: "-cache-dir <dir>", Description: "resume spool cache; default is OS user cache (1 GiB / 7 days)"},
					},
				},
				{
					Title: "Deprecated aliases",
					Flags: []clihelp.Flag{
						{Names: "-pass <secret>", Description: "alias for -password"},
						{Names: "-in <path>", Description: "alias for -upload"},
						{Names: "-filename <name>", Description: "alias for -download"},
					},
				},
			},
			[]string{
				"Go's flag parser accepts both -flag and --flag forms.",
				"The client rejects conflicting modes instead of choosing one by precedence.",
				"Use -tcp when UDP truncation, loss, or resolver policy breaks large downloads.",
			},
		)
	}
}

func (r *txtResolver) query(name string) (string, error) {
	return r.queryNames([]string{name})
}

func (r *txtResolver) queryNames(names []string) (string, error) {
	return r.queryNamesControlled(names, nil)
}

func (r *txtResolver) queryNamesControlled(names []string, control *downloadControl) (string, error) {
	return r.queryNamesContext(context.Background(), names, control)
}

func (r *txtResolver) queryNamesContext(ctx context.Context, names []string, control *downloadControl) (string, error) {
	if len(names) == 0 || strings.TrimSpace(names[0]) == "" {
		return "", errors.New("empty DNS query name")
	}
	retries := r.retries
	if retries < 1 {
		retries = 1
	}

	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		name := names[(attempt-1)%len(names)]
		if control != nil && !control.limiter.acquire() {
			return "", errResolverClosed
		}
		started := time.Now()
		value, err := r.queryOnceContext(ctx, name)
		if control != nil {
			control.observe(time.Now(), time.Since(started), err)
			control.limiter.release()
		}
		if err == nil {
			return value, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		if attempt < retries {
			delay := time.Duration(attempt) * retryBackoff
			if control != nil {
				delay = downloadRetryDelay(attempt)
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", context.Cause(ctx)
			case <-timer.C:
			}
		}
	}
	return "", lastErr
}

func (r *txtResolver) queryOnce(name string) (string, error) {
	return r.queryOnceContext(context.Background(), name)
}

func (r *txtResolver) queryOnceContext(parent context.Context, name string) (string, error) {
	if err := parent.Err(); err != nil {
		return "", err
	}
	if r.isClosed() {
		return "", errResolverClosed
	}
	timeout := r.timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if deadline, ok := parent.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return "", context.DeadlineExceeded
		}
		timeout = min(timeout, remaining)
	}
	if strings.TrimSpace(r.server) == "" {
		if r.port != "" && r.port != defaultDNSPort {
			return "", errors.New("dns-server is required when dns-port is not 53")
		}
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		values, err := net.DefaultResolver.LookupTXT(ctx, fqdn(name))
		if err != nil {
			return "", err
		}
		if len(values) == 0 {
			return "", fmt.Errorf("no TXT response for %s", name)
		}
		return strings.Join(values, ""), nil
	}

	id := randomDNSID()
	q, err := buildTXTQuery(name, id)
	if err != nil {
		return "", err
	}
	addr := net.JoinHostPort(r.server, r.port)
	var resp []byte
	var releaseUDP func()
	if r.useTCP {
		// Persistent pool avoids ephemeral-port exhaustion on
		// multi-thousand-query downloads (parallelism=32 + ~11K
		// chunks bursts out ~16K connections within seconds).
		resp, err = r.exchangeTCP(addr, q, timeout)
	} else {
		resp, releaseUDP, err = r.exchangeUDP(addr, q, timeout)
	}
	if err != nil {
		return "", err
	}
	value, err := parseTXTResponse(resp, binary.BigEndian.Uint16(q[:2]), name)
	if releaseUDP != nil {
		// The parsed value is a fresh string; the pooled scratch
		// buffer behind resp is dead from here on (including the
		// TC-fallback branch below, which overwrites resp with the
		// TCP response).
		releaseUDP()
	}
	if err != nil && !r.useTCP && !r.udpOnly && errors.Is(err, errDNSResponseTruncated) {
		// Per-query TCP fallback: a UDP reply carrying TC=1 mid-transfer
		// (recursive-resolver reply caps like unbound's max-udp-size,
		// finding-6-style middleboxes) used to fail the whole transfer.
		// Retry the same query over DNS-over-TCP once before giving up —
		// the pool is kept for the resolver lifetime so subsequent
		// truncated queries reuse the established connection.
		if deadline, ok := parent.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return "", context.DeadlineExceeded
			}
			timeout = min(timeout, remaining)
		}
		resp, err = r.exchangeTCP(addr, q, timeout)
		if err != nil {
			return "", errors.Join(errDNSResponseTruncated, err)
		}
		value, err = parseTXTResponse(resp, binary.BigEndian.Uint16(q[:2]), name)
	}
	if err != nil {
		return "", fmt.Errorf("%w for %s", err, name)
	}
	return value, nil
}

// exchangeTCP routes a single query through the lazily created persistent
// TCP pool (shared by the -tcp mode and the per-query TC fallback).
func (r *txtResolver) exchangeTCP(addr string, q []byte, timeout time.Duration) ([]byte, error) {
	r.poolMu.Lock()
	if r.closed {
		r.poolMu.Unlock()
		return nil, errResolverClosed
	}
	if r.tcpPool == nil {
		r.tcpPool = newTCPPool(addr)
	}
	pool := r.tcpPool
	r.poolMu.Unlock()
	return pool.exchange(q, timeout)
}

func testConnection(resolver *txtResolver, domain string) (string, error) {
	if domain == "" {
		return "", errors.New("domain is required")
	}
	encoding, err := resolver.query("EnCoDiNg.test." + domain)
	if err != nil {
		return "", err
	}
	if encoding != "base64" && encoding != "base32" {
		return "", fmt.Errorf("server returned unsupported encoding %q", encoding)
	}
	return encoding, nil
}

func testConnectionSharded(resolver *txtResolver, cfg config) (string, error) {
	domains := cfg.retryShardDomains()
	names := make([]string, len(domains))
	for i, domain := range domains {
		names[i] = "EnCoDiNg.test." + domain
	}
	encoding, err := resolver.queryNames(names)
	if err != nil {
		return "", err
	}
	if encoding != "base64" && encoding != "base32" {
		return "", fmt.Errorf("server returned unsupported encoding %q", encoding)
	}
	return encoding, nil
}

func isCatalogError(response string) bool {
	switch response {
	case "Authentication failed.", "Listing disabled.",
		"Directory listing error.", "Incorrect page number.":
		return true
	}
	return false
}

func listFiles(resolver *txtResolver, cfg config) error {
	first, err := resolver.queryNames(authenticatedNames(cfg, "c", nil))
	if err != nil {
		return err
	}
	if isCatalogError(first) {
		return fmt.Errorf("server: %s", first)
	}
	fmt.Println(first)

	matches := regexp.MustCompile(`^Catalog contains (\d+) pages\.$`).FindStringSubmatch(first)
	if len(matches) != 2 {
		return nil
	}
	pages, err := strconv.Atoi(matches[1])
	if err != nil {
		return err
	}
	for page := 0; page < pages; page++ {
		value, err := resolver.queryNames(authenticatedNames(cfg, "c", []string{strconv.Itoa(page)}))
		if err != nil {
			return err
		}
		fmt.Println(value)
	}
	return nil
}

func uploadFile(resolver *txtResolver, cfg config) error {
	inputPath, err := resolveInputPath(cfg.inFile)
	if err != nil {
		return err
	}
	encoding, err := testConnectionSharded(resolver, cfg)
	if err != nil {
		return err
	}
	// Transfer-codec negotiation (audit efficiency idea №2): ask the server
	// whether it accepts zstd-compressed upload streams.  Any failure or
	// unexpected answer keeps the classic gzip pipeline, so old servers
	// (which answer base32 to the EnCoDiNgZstd probe) simply keep working.
	useZstd := false
	if strings.TrimSpace(resolver.server) == "" {
		// LookupTXT validates names before sending them. The +zstd marker
		// and base64 labels with leading/trailing '-' are rejected locally,
		// even though they are legal on the raw DNS wire. Classic base32 +
		// gzip keeps every native-resolver query a valid domain name.
		encoding = "base32"
	} else if value, zerr := resolver.query("EnCoDiNgZstd.test." + cfg.longestBudgetDomain()); zerr == nil && value == "zstd-ok" {
		useZstd = true
	}

	sid, err := protocol.NewSID()
	if err != nil {
		return err
	}
	filenameLabels, err := protocol.EncodeFilenameLabels(filepath.Base(inputPath))
	if err != nil {
		return err
	}
	effectiveChunkSize, err := effectiveUploadChunkSize(cfg.longestBudgetDomain(), sid, cfg.chunkSize)
	if err != nil {
		return err
	}
	spoolDir, err := os.MkdirTemp("", "gdns2tcp-upload-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(spoolDir)
	gzipPath := filepath.Join(spoolDir, "payload.gz")
	protectedPath := filepath.Join(spoolDir, "payload.gdt")
	encodedPath := filepath.Join(spoolDir, "payload.txt")
	if useZstd {
		if err := codec.CompressFileZstd(inputPath, gzipPath); err != nil {
			return fmt.Errorf("compress input file: %w", err)
		}
	} else {
		if err := codec.CompressFile(inputPath, gzipPath); err != nil {
			return fmt.Errorf("compress input file: %w", err)
		}
	}
	if err := secure.ProtectFile(cfg.pass, gzipPath, protectedPath); err != nil {
		return err
	}
	encodedSize, err := codec.EncodeDNSFile(protectedPath, encodedPath, encoding)
	if err != nil {
		return err
	}
	if encodedSize <= 0 || encodedSize > int64(^uint(0)>>1) {
		return errors.New("encoded upload size is out of range")
	}
	chunkCount := int((encodedSize + int64(effectiveChunkSize) - 1) / int64(effectiveChunkSize))
	if chunkCount <= 0 {
		return errors.New("upload has no encoded chunks")
	}
	encodedFile, err := os.Open(encodedPath)
	if err != nil {
		return err
	}
	defer encodedFile.Close()
	// The uinit wire encoding carries the negotiated codec suffix; the
	// spool encoding itself stays the plain base32/base64 form.
	wireEncoding := encoding
	if useZstd {
		wireEncoding += "+zstd"
	}
	initArgs := append([]string{sid, strconv.Itoa(chunkCount), strconv.Itoa(effectiveChunkSize), wireEncoding}, filenameLabels...)
	initNames := authenticatedNames(cfg, "uinit", initArgs)
	if longest := longestNameLen(initNames); longest > 253 {
		return fmt.Errorf("DNS upload init name is %d characters (limit 253); use a shorter filename or domain", longest)
	}
	status, err := resolver.queryNames(initNames)
	if err != nil {
		return err
	}
	if status != "Ready to file uploading" {
		return fmt.Errorf("upload initialization failed: %s", status)
	}

	parallelism := cfg.parallelism
	if parallelism < 1 {
		parallelism = defaultDownloadParallelism
	}
	if parallelism > chunkCount {
		parallelism = chunkCount
	}

	pb := newProgressBar("uploading", chunkCount, effectiveChunkSize)
	jobs := make(chan int, chunkCount)
	for i := 0; i < chunkCount; i++ {
		jobs <- i
	}
	close(jobs)

	// Adaptive upload concurrency (audit OPT-011), mirroring the agent's
	// proven controller in cmd/gdns2tcp-client-proxy:
	//   1. per-chunk retry with backoff — a rate-limited or timed-out chunk
	//      is retried instead of aborting the whole upload (the server acks
	//      duplicate chunk indexes silently, so retries are idempotent);
	//   2. an error-rate-driven limit on active workers — every retry event
	//      counts as an error in a 3 s window; >30 % errors scale the limit
	//      down, <5 % scales it back up, floor of 2 workers.
	limiter := newUploadLimiter(parallelism)
	defer limiter.stop()
	var activeLimit atomic.Int32
	activeLimit.Store(int32(parallelism))
	const (
		uploadChunkMaxAttempts = 3
		uploadRetryBackoff     = 250 * time.Millisecond
	)
	var (
		retryEvents  atomic.Int64
		chunkOKs     atomic.Int64
		stopControl  = make(chan struct{})
		controllerWG sync.WaitGroup
	)
	controllerWG.Add(1)
	go func() {
		defer controllerWG.Done()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-stopControl:
				return
			case <-ticker.C:
				errs := retryEvents.Swap(0)
				successes := chunkOKs.Swap(0)
				cur := int(activeLimit.Load())
				if next := nextUploadLimit(cur, parallelism, successes, errs); next != cur {
					activeLimit.Store(int32(next))
					limiter.set(next)
				}
			}
		}
	}()

	var (
		done      atomic.Bool
		completed atomic.Int32
		firstErr  sync.Once
		uploadErr error
	)

	var wg sync.WaitGroup
	for w := 0; w < parallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// One buffer per worker (audit F-6): the chunk is converted to a
			// string by dnsSafeChunk before the next ReadAt, so nothing escapes.
			chunkBuf := make([]byte, effectiveChunkSize)
			for index := range jobs {
				if done.Load() {
					return
				}
				if !limiter.acquire() {
					return
				}
				// Release on every path, including terminal errors and completion.
				keepGoing := func() bool {
					defer limiter.release()
					if done.Load() {
						return false
					}

					chunk, err := readSpoolChunk(encodedFile, int64(index)*int64(effectiveChunkSize), effectiveChunkSize, chunkBuf)
					if err != nil {
						firstErr.Do(func() { uploadErr = fmt.Errorf("read upload spool chunk %d: %w", index, err) })
						done.Store(true)
						limiter.stop()
						return false
					}
					wireChunk := dnsSafeChunk(string(chunk), encoding)
					labels := codec.ChunkString(wireChunk, 63)
					requestArgs := append([]string{sid, strconv.Itoa(index)}, labels...)
					requestNames := authenticatedNames(cfg, "u", requestArgs)
					if longest := longestNameLen(requestNames); longest > 253 {
						firstErr.Do(func() {
							uploadErr = fmt.Errorf("DNS query name for chunk %d is %d characters (limit 253); reduce -chunk-size or use a shorter domain", index, longest)
						})
						done.Store(true)
						limiter.stop()
						return false
					}
					var response string
					var queryErr error
					for attempt := 1; attempt <= uploadChunkMaxAttempts; attempt++ {
						if done.Load() {
							return false
						}
						response, queryErr = resolver.queryNames(requestNames)
						if queryErr == nil {
							chunkOKs.Add(1)
							break
						}
						retryEvents.Add(1)
						if attempt < uploadChunkMaxAttempts && !done.Load() {
							select {
							case <-stopControl:
							case <-time.After(uploadRetryBackoff * time.Duration(attempt)):
							}
						}
					}
					if queryErr != nil {
						firstErr.Do(func() { uploadErr = fmt.Errorf("upload chunk %d: %w", index, queryErr) })
						done.Store(true)
						limiter.stop()
						return false
					}
					// Server returns: chunk index (ack) or "-1" (upload complete).
					// An error is a non-numeric string.
					respIdx, parseErr := strconv.Atoi(response)
					if parseErr != nil {
						firstErr.Do(func() { uploadErr = fmt.Errorf("server returned upload error: %s", response) })
						done.Store(true)
						limiter.stop()
						return false
					}
					if respIdx == -1 {
						done.Store(true)
						limiter.stop()
					} else if respIdx != index {
						firstErr.Do(func() {
							uploadErr = fmt.Errorf("upload chunk %d: server acknowledged chunk %d instead", index, respIdx)
						})
						done.Store(true)
						limiter.stop()
						return false
					}
					n := int(completed.Add(1))
					pb.render(n)
					return !done.Load()
				}()
				if !keepGoing {
					return
				}
			}
		}()
	}

	wg.Wait()
	close(stopControl)
	controllerWG.Wait()
	if uploadErr != nil {
		return uploadErr
	}
	pb.finish(chunkCount)
	return nil
}

func downloadFile(resolver *txtResolver, cfg config) error {
	if strings.TrimSpace(cfg.filename) == "" {
		return errors.New("filename is required for download")
	}
	outputPath := cfg.outFile
	if strings.TrimSpace(outputPath) == "" {
		outputPath = cfg.filename
	}
	outputPath, err := resolveOutputPath(outputPath)
	if err != nil {
		return err
	}
	// Early refusal (audit M1b.1 / F-2): fail before any DNS round-trip.
	if err := checkOutputAbsent(outputPath); err != nil {
		return err
	}

	progress := newDownloadProgress(resolver, nil, cfg.noProgressTimeout)
	defer progress.stop()
	sid, err := protocol.NewSID()
	if err != nil {
		return err
	}
	filenameLabels, err := protocol.EncodeFilenameLabels(filepath.Base(cfg.filename))
	if err != nil {
		return err
	}
	initArgs := append([]string{sid}, filenameLabels...)
	initNames := authenticatedNames(cfg, "dinit", initArgs)
	if longest := longestNameLen(initNames); longest > 253 {
		return fmt.Errorf("DNS download init name is %d characters (limit 253); use a shorter filename or domain", longest)
	}
	initCtx, initCancel := progress.queryContext()
	chunkCountText, err := resolver.queryNamesContext(initCtx, initNames, nil)
	initCancel()
	if err != nil {
		return progress.failure(err)
	}
	chunkCount, err := strconv.Atoi(chunkCountText)
	if err != nil || chunkCount <= 0 {
		return fmt.Errorf("download initialization failed: %s", chunkCountText)
	}

	batchSize := cfg.batch
	if batchSize < 1 {
		batchSize = defaultDownloadBatch
	}
	if batchSize > maxDownloadBatch {
		return errors.New("download batch exceeds 32 chunks")
	}
	metaCtx, metaCancel := progress.queryContext()
	sourceSHA256, encodedSize, ok := fetchDownloadSourceSHA256Context(metaCtx, resolver, cfg, sid, chunkCount)
	metaCancel()
	if !ok {
		if cause := context.Cause(progress.ctx); cause != nil {
			return cause
		}
		return progress.failure(errors.New("download metadata is unavailable or malformed"))
	}
	if err := validateDownloadShape(chunkCount, batchSize, encodedSize, cfg.maxDownloadBytes); err != nil {
		return err
	}
	nBatches := (chunkCount + batchSize - 1) / batchSize

	cacheRoot := cfg.cacheDir
	temporaryCacheRoot := ""
	if cfg.noResume || cacheRoot == "" {
		var err error
		temporaryCacheRoot, err = os.MkdirTemp("", "gdns2tcp-download-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temporaryCacheRoot)
		cacheRoot = temporaryCacheRoot
	}
	cache := newResumeCache(cacheRoot, cfg.domain, cfg.filename, true)
	if err := cache.acquireLockContext(progress.ctx); err != nil {
		return err
	}
	defer cache.close()
	if err := cache.acquireQuotaLockContext(progress.ctx); err != nil {
		return err
	}
	if temporaryCacheRoot == "" {
		reserveBytes := encodedSize + int64(bitmapBytes(nBatches)) + 4096
		if reserveBytes < encodedSize {
			return errors.New("resume cache reservation overflows int64")
		}
		if err := pruneResumeCacheForLocked(cacheRoot, defaultResumeCacheBytes, defaultResumeCacheTTL, reserveBytes, cache.dir); err != nil {
			return fmt.Errorf("prune download resume cache: %w", err)
		}
	}
	completed, err := cache.open(chunkCount, batchSize, sourceSHA256, encodedSize)
	quotaErr := cache.releaseQuotaLock()
	if err != nil {
		return fmt.Errorf("open download spool: %w", err)
	}
	if quotaErr != nil {
		return fmt.Errorf("release download resume quota lock: %w", quotaErr)
	}
	usedCachedBatches := len(completed) > 0 && temporaryCacheRoot == ""
	pb := newProgressBar("downloading", chunkCount, codec.TXTChunkSize)
	if err := transferDownload(resolver, cfg, cache, sid, completed, pb, progress); err != nil {
		return err
	}
	progress.stop()
	if err := cache.sync(); err != nil {
		return fmt.Errorf("sync download spool: %w", err)
	}
	spoolPath := cache.path()
	if err := cache.closeSpool(); err != nil {
		return err
	}
	if err := decodeDownloadedFile(spoolPath, cfg.pass, outputPath, cfg.maxDownloadBytes, sourceSHA256); err != nil {
		// A publish refusal (errors.Is(err, os.ErrExist)) means the payload
		// decoded, decrypted and digest-verified - the transfer succeeded
		// except for publishing. The spool cannot serve a useful retry
		// (checkOutputAbsent makes this path TOCTOU-rare, and a retry would
		// refuse again), and leaving it warm produced the 0.6 s / 5.8 s
		// warm-download alternation (report N.3.2 root cause). Clear it.
		if errors.Is(err, os.ErrExist) {
			_ = cache.clear()
			return err
		}
		if usedCachedBatches {
			_ = cache.clear()
			_ = cache.releaseLock()
			retryCfg := cfg
			retryCfg.noResume = true
			return downloadFile(resolver, retryCfg)
		}
		return err
	}
	_ = cache.clear()
	fmt.Printf("saved %s\n", outputPath)
	return nil
}

func fetchDownloadSourceSHA256Context(ctx context.Context, resolver *txtResolver, cfg config, sid string, chunkCount int) (string, int64, bool) {
	resp, err := resolver.queryNamesContext(ctx, authenticatedNames(cfg, "dmeta", []string{sid}), nil)
	if err != nil {
		return "", 0, false
	}
	metaChunkCount, sourceSHA256, encodedSize, ok := parseDownloadMeta(resp)
	if !ok || metaChunkCount != chunkCount {
		return "", 0, false
	}
	return sourceSHA256, encodedSize, true
}

func parseDownloadMeta(value string) (chunkCount int, sourceSHA256 string, encodedSize int64, ok bool) {
	parts := strings.Split(value, "|")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, "", 0, false
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n <= 0 {
		return 0, "", 0, false
	}
	digest := strings.ToLower(parts[1])
	if len(digest) != sha256HexLength {
		return 0, "", 0, false
	}
	for _, r := range digest {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			continue
		}
		return 0, "", 0, false
	}
	if len(parts) == 2 {
		return n, digest, 0, true
	}
	encodedSize, err = strconv.ParseInt(parts[2], 10, 64)
	if err != nil || encodedSize <= 0 || encodedSize > int64(n)*codec.TXTChunkSize || encodedSize <= int64(n-1)*codec.TXTChunkSize {
		return 0, "", 0, false
	}
	return n, digest, encodedSize, true
}

const sha256HexLength = 64

func validateDownloadShape(chunkCount, batchSize int, encodedSize, maxDownloadBytes int64) error {
	if chunkCount <= 0 || batchSize <= 0 || encodedSize <= 0 || maxDownloadBytes <= 0 {
		return errors.New("invalid authenticated download metadata")
	}
	maxEncoded := codec.MaxEncodedSizeForSource(maxDownloadBytes)
	if encodedSize > maxEncoded {
		return fmt.Errorf("encoded download exceeds configured byte limit")
	}
	maxChunks := (encodedSize + codec.TXTChunkSize - 1) / codec.TXTChunkSize
	if int64(chunkCount) != maxChunks {
		return errors.New("download metadata chunk count does not match encoded size")
	}
	if chunkCount > int(^uint(0)>>1)-batchSize+1 {
		return errors.New("download batch count overflows int")
	}
	return nil
}

// decodeDownloadedFile verifies and transforms the on-disk base64 spool into
// an output temp file, validates the source digest, then atomically publishes
// it without overwriting an existing destination.
func decodeDownloadedFile(spoolPath, pass, outputPath string, maxDownloadBytes int64, sourceSHA256 string) error {
	dir := filepath.Dir(outputPath)
	protected, err := os.CreateTemp(dir, ".gdns2tcp-protected-*")
	if err != nil {
		return err
	}
	protectedPath := protected.Name()
	if err := protected.Close(); err != nil {
		_ = os.Remove(protectedPath)
		return err
	}
	defer os.Remove(protectedPath)
	if _, err := codec.DecodeDNSFile(spoolPath, protectedPath, "base64"); err != nil {
		return fmt.Errorf("decode download payload: %w", err)
	}
	compressed, err := os.CreateTemp(dir, ".gdns2tcp-compressed-*")
	if err != nil {
		return err
	}
	compressedPath := compressed.Name()
	if err := compressed.Close(); err != nil {
		_ = os.Remove(compressedPath)
		return err
	}
	defer os.Remove(compressedPath)
	if err := secure.OpenFile(pass, protectedPath, compressedPath); err != nil {
		return err
	}
	// Peak-disk trim (audit F-5): the decoded wire payload served its only
	// purpose (OpenFile input). Remove it now - the exit-time defer turns
	// into a no-op - so the output dir peaks at two intermediates
	// (compressed + tmpOutput) instead of three file-sized copies.
	_ = os.Remove(protectedPath)
	tmpOutput, err := os.CreateTemp(dir, ".gdns2tcp-output-*")
	if err != nil {
		return err
	}
	tmpOutputPath := tmpOutput.Name()
	if err := tmpOutput.Close(); err != nil {
		_ = os.Remove(tmpOutputPath)
		return err
	}
	publish := false
	defer func() {
		if !publish {
			_ = os.Remove(tmpOutputPath)
		}
	}()
	if _, err := codec.DecompressFileLimit(compressedPath, tmpOutputPath, maxDownloadBytes); err != nil {
		return err
	}
	digest, err := fileSHA256(tmpOutputPath)
	if err != nil {
		return err
	}
	if !strings.EqualFold(digest, sourceSHA256) {
		return errors.New("download source digest mismatch")
	}
	if err := publishOutputNoOverwrite(tmpOutputPath, outputPath); err != nil {
		return err
	}
	publish = true
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, 64*1024)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func publishOutputNoOverwrite(tmpPath, outputPath string) error {
	if err := os.Link(tmpPath, outputPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return outputExistsError{outputPath}
		}
		return err
	}
	return os.Remove(tmpPath)
}

func resolveInputPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("input file is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("input path is a directory: %s", abs)
	}
	return abs, nil
}

func resolveOutputPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("output file is required")
	}
	return filepath.Abs(path)
}

// outputExistsError refuses an existing destination while still matching
// os.ErrExist via errors.Is (audit M1b.1 / F-2). The user-visible text is
// unchanged from the late-publish refusal so existing scripts and tests
// that match the message keep working.
type outputExistsError struct{ path string }

func (e outputExistsError) Error() string {
	return "output file already exists: " + e.path
}

func (e outputExistsError) Is(target error) bool { return target == os.ErrExist }

// checkOutputAbsent is the EARLY destination existence check. It runs before
// dinit so a download to an existing -out fails in milliseconds instead of
// after the full transfer (report N.3.1: a 10 MiB download used to be wasted;
// the failed publish also left the resume spool warm, which produced the
// 0.6 s / 5.8 s warm-download alternation - N.3.2 root cause).
// os.Lstat (not Stat) deliberately matches the late os.Link semantics: a
// symlink counts as existing even if its target is missing. The late
// os.Link in publishOutputNoOverwrite stays as the TOCTOU-safe final gate -
// between this check and the publish the destination may still appear.
func checkOutputAbsent(outputPath string) error {
	if _, statErr := os.Lstat(outputPath); statErr == nil {
		return outputExistsError{outputPath}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat output file %s: %w", outputPath, statErr)
	}
	return nil
}

func writeOutput(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("output file already exists: %s", path)
	}
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write output file: %w", writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close output file: %w", closeErr)
	}
	return nil
}

func effectiveUploadChunkSize(domain, sid string, requested int) (int, error) {
	if requested <= 0 {
		requested = defaultChunkSize
	}
	if requested > defaultChunkSize {
		requested = defaultChunkSize
	}
	// Reserve an index placeholder wide enough for every legal chunk
	// index the server will accept. Using a fixed narrow width here
	// caused uploads with chunkCount > 10^width to overflow the
	// 253-char QNAME budget mid-transfer.
	indexPlaceholder := strings.Repeat("9", uploadIndexPlaceholderWidth)
	for size := requested; size >= minChunkSize; size-- {
		dummy := strings.Repeat("a", size)
		args := append([]string{sid, indexPlaceholder}, codec.ChunkString(dummy, 63)...)
		name := authenticatedNameWithTimestamp("secret", domain, protocol.AuthDomain(domain), "u", args, protocol.CurrentTimestamp(time.Now()))
		if len(name) <= 253 {
			return size, nil
		}
	}
	return 0, errors.New("domain is too long for DNS upload chunks")
}

// dnsSafeReplacer maps the two base64 characters that are illegal inside
// DNS labels onto DNS-safe substitutes and drops padding. Package-level
// because strings.Replacer is immutable and safe for concurrent use —
// building it per chunk dominated upload-path allocations (optimization
// audit OPT-002: 14.07 GB over the bench_e2e matrix, 11.7 % of all
// client allocations).
var dnsSafeReplacer = strings.NewReplacer("+", "_", "/", "-", "=", "")

func dnsSafeChunk(chunk, encoding string) string {
	safe := dnsSafeReplacer.Replace(chunk)
	if encoding == "base32" {
		return strings.ToLower(safe)
	}
	return safe
}

// readSpoolChunk reads one encoded upload chunk at offset into buf
// (audit F-6: each upload worker passes one buffer it allocated once, so a
// 58K-chunk upload drops from 58K allocations to -parallelism). The
// returned slice is buf[:n]; the caller must finish with it before the
// next call - the only consumer (uploadFile) converts it to a string
// immediately.
func readSpoolChunk(f *os.File, offset int64, max int, buf []byte) ([]byte, error) {
	if max <= 0 || offset < 0 {
		return nil, errors.New("invalid spool read")
	}
	if len(buf) < max {
		buf = make([]byte, max)
	}
	n, err := f.ReadAt(buf[:max], offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[:n], nil
}

// authenticatedName builds a signed QNAME. canonicalDomain drives the
// HMAC (server verifies against its own canonical -domain), while
// shardAuthDomain (AuthDomain-normalized) picks the suffix that ends
// the QNAME. For single-domain configs the two are equivalent.
func authenticatedName(secret, canonicalDomain, shardAuthDomain, command string, args []string) string {
	return authenticatedNameWithTimestamp(secret, canonicalDomain, shardAuthDomain, command, args, protocol.CurrentTimestamp(time.Now()))
}

func authenticatedNameWithTimestamp(secret, canonicalDomain, shardAuthDomain, command string, args []string, timestamp string) string {
	token := protocol.AuthToken(secret, canonicalDomain, command, timestamp, args)
	labels := make([]string, 0, len(args)+3)
	labels = append(labels, args...)
	labels = append(labels, timestamp, token)
	// command must already be lowercase — JoinNameFast's contract.
	return protocol.JoinNameFast(shardAuthDomain, command, labels)
}

// longestNameLen returns the maximum wire length across a slice of
// authenticatedNames outputs. Callers check against 253 to reject a
// QNAME that would overflow the DNS name limit on ANY shard, not just
// the canonical one — a longer shard could otherwise trip the
// in-flight `len(name) > 253` guard in queryOnce after the first
// resolve fails and the retry rotates onto that shard.
func longestNameLen(names []string) int {
	max := 0
	for _, n := range names {
		if len(n) > max {
			max = len(n)
		}
	}
	return max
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

// longestBudgetDomain returns the longest configured shard domain, or
// canonical as a fallback for configs constructed without parseFlags
// (test fixtures). Used by the QNAME-length budget calc so no shard
// can silently overflow the 253-char limit.
func (c config) longestBudgetDomain() string {
	if c.shardLongest != "" {
		return c.shardLongest
	}
	return c.domain
}

// pickShardAuthDomain returns the next shard AuthDomain suffix by
// round-robining shardRotor. Single-domain / fallback configs skip
// the atomic and return AuthDomain(cfg.domain).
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

func (c config) retryShardDomains() []string {
	domains := c.shardDomains
	if len(domains) == 0 {
		return []string{c.domain}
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
