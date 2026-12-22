package dnsserver

import (
	"bufio"
	"container/list"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gdns2tcp/internal/codec"
	secure "gdns2tcp/internal/crypto"
	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"

	"github.com/miekg/dns"
)

const (
	DefaultMaxUploadBytes         = 32 << 20
	DefaultMaxDownloadBytes       = 256 << 20
	DefaultMaxClientArtifactBytes = 128 << 20
	DefaultCacheMaxBytes          = 1 << 30
	DefaultCacheTTL               = 24 * time.Hour
	// clientChunkSize is the base64 chunk length used when serving downloadable
	// client artifacts over DNS. 254 fills a single DNS TXT character-string
	// (max 255 bytes) with one byte of safety margin. Independent from the
	// client's upload chunking.
	clientChunkSize        = 254
	maxClientTransferState = 1024
	// A 256 MiB incompressible download expands to roughly 358 MiB after
	// gzip/GDT2/base64, or about 1.41 million 254-byte TXT chunks.  Keep the
	// guard above that real worst case; transfer state is now disk-backed, so
	// this no longer implies a multi-million-element in-memory payload.
	maxTransferChunks    = 2_000_000
	maxDownloadBatch     = 32
	maxConcurrentUploads = 128
	transferTTL          = 10 * time.Minute
	clientTransferTTL    = 10 * time.Minute
	authFailedResponse   = "Authentication failed."
)

var dnsToBase64 = strings.NewReplacer("_", "+", "-", "/")

type Config struct {
	Domain                 string
	Secret                 string
	DataDir                string
	ClientArtifacts        []ClientArtifactConfig
	MaxClientArtifactBytes int64
	AllowList              bool
	MaxUploadBytes         int64
	MaxDownloadBytes       int64
	AllowProxy             bool
	SocksNoAuth            bool
	// ReverseAllowTargets optionally restricts which TARGET_HOST:TARGET_PORT
	// endpoints agent-initiated reverse tunnels (rconnect, TIER F) may dial.
	// Empty keeps the SOCKS trust model (secret holder may dial anything the
	// server can reach); entries must be "host:port" and are matched exactly.
	ReverseAllowTargets []string
	MetricsAddr         string
	SocksMaxConnPerIP   int
	ProxyMaxConn        int
	ProxyBufBytes       int
	ProxyWatchdogWindow time.Duration
	CacheDir            string
	CacheMaxBytes       int64
	CacheTTL            time.Duration
	Logger              *log.Logger
}

type ClientArtifactConfig struct {
	Alias    string
	Path     string
	Required bool
}

type Server struct {
	// domain is the canonical domain: the one used to derive authDomain
	// (which is baked into the HMAC of every authenticated request).
	// Callers always sign under this name regardless of which shard
	// domain they route the query through.
	domain string
	// domains is the full accepted set (canonical first, then shards).
	// hasDomainSuffix / parseCommand walk this list to decide whether
	// an inbound QNAME belongs to us. For single-domain configs it has
	// exactly one entry equal to domain.
	domains                []string
	authDomain             string
	secret                 string
	dataDir                string
	allowList              bool
	maxUploadBytes         int64
	maxDownloadBytes       int64
	maxClientArtifactBytes int64
	cacheDir               string
	cacheMaxBytes          int64
	cacheTTL               time.Duration
	allowProxy             bool
	socksNoAuth            bool
	// reverseAllowTargets is the normalized -reverse-allow-target set; nil
	// means unset (any well-formed target is allowed).
	reverseAllowTargets map[string]struct{}
	logger              *log.Logger

	mu                sync.Mutex
	downloads         map[string]downloadState
	uploads           map[string]*uploadState
	uploadCompletions map[string]*uploadCompletion

	downloadCache      map[string]downloadCacheEntry
	downloadCacheOrder *list.List
	downloadCacheIndex map[string]*list.Element
	downloadCacheBytes int64

	downloadCacheReserved int64
	downloadCacheBuilds   map[string]*downloadCacheBuild
	artifactMu            sync.Mutex
	artifactLocks         map[string]*sync.Mutex
	artifactReadHook      func(string)
	clientArtifacts       map[string]clientArtifact
	clientArtifactPaths   map[string]string

	// Catalog cache (audit OPT-009): the TTL bounds listing staleness to
	// one second on any filesystem — coarse-mtime filesystems included,
	// which is why validation is time-based rather than mtime-based.
	catalogMu       sync.Mutex
	catalogPages    []string
	catalogAt       time.Time
	catalogValid    bool
	clientTransfers map[string]clientTransfer
	reverse         *reverseState
	metrics         *Metrics

	janitorStop      chan struct{}
	janitorDone      chan struct{}
	shutdownOnce     sync.Once
	finishUploadHook func()
}

type clientArtifact struct {
	name        string
	path        string
	identity    os.FileInfo
	size        int64
	mtime       time.Time
	sha256      string
	encodedSize int64
	chunkCount  int
}

type clientTransfer struct {
	seen       []byte
	seenCount  int
	lastBucket int
	lastSeen   time.Time
}

type downloadState struct {
	filename     string
	cacheKey     string
	chunkCount   int
	encodedSize  int64
	sourceSHA256 string
	expires      time.Time
}

type downloadCacheEntry struct {
	spoolPath    string
	metaPath     string
	spoolFile    *os.File
	mtime        time.Time
	size         int64
	sha256       string
	encodedSize  int64
	chunkCount   int
	lastAccess   time.Time
	expires      time.Time
	lastMetaSave time.Time
	active       int
}

type downloadCacheBuild struct {
	done chan struct{}
	key  string
	err  error
}

type uploadState struct {
	mu          sync.Mutex
	closed      bool
	spool       *os.File
	bw          *bufio.Writer // buffers the sequential spool writes (all writes hold state.mu — audit OPT-004)
	filename    string
	path        string
	spoolPath   string
	fingerprint string
	total       int
	chunkSize   int
	encoding    string         // payload encoding without the codec suffix ("base32"/"base64")
	codec       string         // transfer compression codec: "gzip" (default) or "zstd"
	nextIndex   int            // sequential write cursor — flushed up to (but not including) this index
	received    map[int][]byte // out-of-order chunks buffered until their predecessors arrive
	expires     time.Time
}

type uploadCompletion struct {
	done        chan struct{}
	fingerprint string
	finalIndex  int
	result      string
	expires     time.Time
}

func New(cfg Config) (*Server, error) {
	domain, domains, err := normalizeDomains(cfg.Domain)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Secret) == "" {
		return nil, errors.New("secret is required")
	}
	dataDir := cfg.DataDir
	if dataDir == "" {
		dataDir = "."
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data dir: %w", err)
	}
	info, err := os.Stat(absDataDir)
	if err != nil {
		return nil, fmt.Errorf("stat data dir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("data dir %q is not a directory", absDataDir)
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = DefaultMaxUploadBytes
	}
	if cfg.MaxDownloadBytes <= 0 {
		cfg.MaxDownloadBytes = DefaultMaxDownloadBytes
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(absDataDir, ".gdns2tcp-cache")
	}
	cacheDir, err = filepath.Abs(cacheDir)
	if err != nil {
		return nil, fmt.Errorf("resolve cache dir: %w", err)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	if cfg.CacheMaxBytes <= 0 {
		cfg.CacheMaxBytes = DefaultCacheMaxBytes
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultCacheTTL
	}
	if cfg.SocksMaxConnPerIP == 0 {
		cfg.SocksMaxConnPerIP = DefaultSocksMaxConnPerIP
	}
	if cfg.MaxClientArtifactBytes <= 0 {
		cfg.MaxClientArtifactBytes = DefaultMaxClientArtifactBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	var reverseAllowTargets map[string]struct{}
	if len(cfg.ReverseAllowTargets) > 0 {
		var err error
		reverseAllowTargets, err = normalizeReverseTargets(cfg.ReverseAllowTargets)
		if err != nil {
			return nil, err
		}
	}

	server := &Server{
		domain:                 domain,
		domains:                domains,
		authDomain:             protocol.AuthDomain(domain),
		secret:                 cfg.Secret,
		dataDir:                absDataDir,
		allowList:              cfg.AllowList,
		maxUploadBytes:         cfg.MaxUploadBytes,
		maxDownloadBytes:       cfg.MaxDownloadBytes,
		maxClientArtifactBytes: cfg.MaxClientArtifactBytes,
		cacheDir:               cacheDir,
		cacheMaxBytes:          cfg.CacheMaxBytes,
		cacheTTL:               cfg.CacheTTL,
		allowProxy:             cfg.AllowProxy,
		socksNoAuth:            cfg.SocksNoAuth,
		reverseAllowTargets:    reverseAllowTargets,
		logger:                 logger,
		downloads:              make(map[string]downloadState),
		uploads:                make(map[string]*uploadState),
		uploadCompletions:      make(map[string]*uploadCompletion),
		downloadCache:          make(map[string]downloadCacheEntry),
		downloadCacheOrder:     list.New(),
		downloadCacheIndex:     make(map[string]*list.Element),
		downloadCacheBuilds:    make(map[string]*downloadCacheBuild),
		clientArtifacts:        make(map[string]clientArtifact),
		artifactLocks:          make(map[string]*sync.Mutex),
		clientArtifactPaths:    make(map[string]string),
		clientTransfers:        make(map[string]clientTransfer),
		janitorStop:            make(chan struct{}),
		janitorDone:            make(chan struct{}),
		metrics:                newMetrics(),
	}
	if err := server.cleanupOrphanCacheFiles(); err != nil {
		return nil, err
	}
	server.cleanupOrphanUploadFiles(time.Now().UTC())
	if err := server.loadDownloadCache(); err != nil {
		return nil, err
	}
	if cfg.AllowProxy {
		server.reverse = newReverseState(cfg.ProxyBufBytes, cfg.ProxyMaxConn, cfg.ProxyWatchdogWindow, cfg.SocksMaxConnPerIP, logger)
	}
	for _, artifact := range cfg.ClientArtifacts {
		alias := strings.ToLower(strings.TrimSpace(artifact.Alias))
		if path := strings.TrimSpace(artifact.Path); alias != "" && path != "" {
			server.clientArtifactPaths[alias] = path
		}
		if err := server.prepareClientArtifact(artifact); err != nil {
			return nil, err
		}
	}
	server.startJanitor()
	return server, nil
}

// Shutdown stops background work, closes proxy tunnels and transfer files,
// and removes unfinished uploads. Durable download cache files are preserved.
// Stop accepting DNS requests before calling Shutdown. Idempotent.
func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		close(s.janitorStop)
		<-s.janitorDone
		s.proxyShutdown()
		s.closeTransferFiles()
	})
}

func (s *Server) closeTransferFiles() {
	s.mu.Lock()
	uploads := s.uploads
	s.uploads = make(map[string]*uploadState)
	clear(s.downloads)
	var cacheFiles []*os.File
	for key, entry := range s.downloadCache {
		if entry.spoolFile != nil {
			cacheFiles = append(cacheFiles, entry.spoolFile)
			entry.spoolFile = nil
			s.downloadCache[key] = entry
		}
	}
	s.mu.Unlock()

	for _, state := range uploads {
		state.mu.Lock()
		state.closed = true
		spool, spoolPath := state.spool, state.spoolPath
		state.spool = nil
		state.mu.Unlock()
		if spool != nil {
			_ = spool.Close()
		}
		_ = os.Remove(spoolPath)
	}
	for _, f := range cacheFiles {
		_ = f.Close()
	}
}

func (s *Server) startJanitor() {
	go func() {
		defer close(s.janitorDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.cleanupExpired()
			case <-s.janitorStop:
				return
			}
		}
	}()
}

func (s *Server) Domain() string {
	return s.domain
}

// Domains returns every accepted shard suffix, canonical first. For
// single-domain configs the slice has exactly one entry equal to
// Domain(). Callers must not mutate the returned slice.
func (s *Server) Domains() []string {
	return s.domains
}

func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)

	if len(r.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		if err := w.WriteMsg(resp); err != nil {
			s.logger.Printf("write DNS response: %v", err)
		}
		return
	}

	q := r.Question[0]
	matchedDomain, ok := hasAnyDomainSuffix(q.Name, s.domains)
	if !ok {
		resp.Rcode = dns.RcodeNameError
		if err := w.WriteMsg(resp); err != nil {
			s.logger.Printf("write DNS response: %v", err)
		}
		return
	}

	// This process is the authoritative endpoint for every configured shard.
	// Recursive resolvers use AA to distinguish a real delegated answer from
	// a lame/non-authoritative response. Omitting it made high-volume proxy
	// traffic work reliably only when clients bypassed recursion with -ds.
	resp.Authoritative = true

	if q.Qtype != dns.TypeTXT {
		// Names below the dynamic tunnel zone exist for TXT. A query for a
		// different type is therefore NODATA (NOERROR with an empty answer),
		// not NXDOMAIN. Returning NXDOMAIN here lets recursive resolvers
		// negatively cache the name and suppress later TXT traffic.
		resp.Rcode = dns.RcodeSuccess
		if err := w.WriteMsg(resp); err != nil {
			s.logger.Printf("write DNS response: %v", err)
		}
		return
	}

	// C1 uplink: an axchg write may carry its chunk bundle in the query's
	// ADDITIONAL TXT record beside the EDNS OPT. Every other command
	// ignores it; the extraction is cheap and capped so a hostile sender
	// cannot inflate per-query work.
	answer := s.handleTXTOnDomainExtra(q.Name, matchedDomain, clientID(w.RemoteAddr()), extractUplinkExtra(q.Name, r.Extra))
	resp.Answer = append(resp.Answer, &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   q.Name,
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET,
			Ttl:    0,
		},
		Txt: answer,
	})
	// A batched TXT reply can legitimately exceed the client's advertised
	// EDNS0 payload (large -batch values). Over UDP the datagram must be
	// truncated with TC=1: a silently oversized datagram gets cut mid-record
	// by the client's read buffer and surfaces as "truncated RDATA" with no
	// way to engage the TC→TCP path (audit Finding 6). TCP replies keep the
	// full size (framed, up to 64 KiB).
	if addr := w.RemoteAddr(); addr != nil && addr.Network() == "udp" {
		resp.Truncate(udpResponseLimit(r))
	}
	if err := w.WriteMsg(resp); err != nil {
		s.logger.Printf("write DNS response: %v", err)
	}
}

// udpResponseLimit returns the maximum UDP reply size for a request: the
// client's advertised EDNS0 payload (classic 512-byte limit for clients
// without EDNS0). The advertised value is authoritative — the client is
// responsible for its read buffer matching it (the shipped file client
// advertises 4096, the reverse-SOCKS5 agent 8192; capping below an
// advertisement would TC-legitimately-sized axchg replies, audit Finding 6).
func udpResponseLimit(r *dns.Msg) int {
	size := 512
	if edns := r.IsEdns0(); edns != nil && int(edns.UDPSize()) > size {
		size = int(edns.UDPSize())
	}
	return size
}

// extractUplinkExtra collects the C1 uplink bundle carried in a query's
// ADDITIONAL section: TXT records under the question name (the agent sends
// exactly one, owner name a compression pointer to the question), ignoring
// the EDNS OPT record resolvers may join in. Capped hard — the strings feed
// one AEAD open per chunk, and only the axchg write path consumes them.
func extractUplinkExtra(qName string, rrs []dns.RR) [][]byte {
	var out [][]byte
	total := 0
	for _, rr := range rrs {
		txt, ok := rr.(*dns.TXT)
		if !ok || txt.Hdr.Class != dns.ClassINET || !strings.EqualFold(txt.Hdr.Name, qName) {
			continue
		}
		// miekg stores TXT character-strings ESCAPED (\DDD / \X for every
		// byte outside the printable range); the frames below are raw sealed
		// ciphertext octets, so un-escape exactly like the library's own TXT
		// packer before walking them.
		for _, part := range dnshelpers.TXTStringParts(txt.Txt) {
			if total+len(part) > gproxy.ExtraUplinkMaxRDBytes {
				return nil
			}
			total += len(part)
			out = append(out, part)
		}
	}
	return out
}

// handleTXT is the entry point used by direct-invocation tests. It
// rediscovers the shard suffix itself, then delegates to
// handleTXTOnDomain. Production traffic reaches handleTXTOnDomain
// directly from ServeDNS, which has already computed matchedDomain.
func (s *Server) handleTXT(name, client string) []string {
	matchedDomain, ok := hasAnyDomainSuffix(name, s.domains)
	if !ok {
		return []string{"Invalid gdns2tcp request."}
	}
	return s.handleTXTOnDomain(name, matchedDomain, client)
}

// handleTXTOnDomain dispatches a validated inbound query. matchedDomain
// must be the shard suffix hasAnyDomainSuffix picked — parseCommand
// uses it to trim the right suffix off the query name. HMAC checks
// downstream always run against s.authDomain (canonical), so the shard
// the client happened to route through has no effect on auth.
func (s *Server) handleTXTOnDomain(name, matchedDomain, client string) []string {
	return s.handleTXTOnDomainExtra(name, matchedDomain, client, nil)
}

// handleTXTOnDomainExtra is handleTXTOnDomain with the C1 ADDITIONAL-section
// uplink bundle (nil for the classic presentation).
func (s *Server) handleTXTOnDomainExtra(name, matchedDomain, client string, extra [][]byte) []string {
	args, command, ok := parseCommand(name, matchedDomain)
	if !ok {
		return []string{"Invalid gdns2tcp request."}
	}
	now := time.Now().UTC()
	s.metrics.QueriesTotal.Add(1)
	s.metrics.command(command).Add(1)
	answer := s.dispatchCommand(command, args, now, client, extra)
	if len(answer) > 0 && answer[0] == authFailedResponse {
		s.metrics.AuthFailures.Add(1)
	}
	return answer
}

// dispatchCommand routes a validated inbound command to its handler. Split
// out of handleTXTOnDomain so the metrics wrapper sees the final answer
// (auth-failure accounting) without touching the per-command handlers.
func (s *Server) dispatchCommand(command string, args []string, now time.Time, client string, extra [][]byte) []string {
	switch command {
	case "test":
		return s.testConnection(args)
	case "c":
		return s.catalog(args, now)
	case "dinit":
		return s.downloadInit(args, now)
	case "dmeta":
		return s.downloadMeta(args, now)
	case "d":
		return s.downloadChunk(args, now)
	case "db":
		return s.downloadBatch(args, now)
	case "apoll":
		return s.proxyAgentPoll(args, now, client)
	case "aopen":
		return s.proxyAgentOpen(args, now)
	case "rconnect":
		return s.proxyAgentConnect(args, now)
	case "astatus":
		return s.proxyAgentStatus(args, now)
	case "aread":
		return s.proxyAgentRead(args, now)
	case "awrite":
		return s.proxyAgentWrite(args, now)
	case "aclose":
		return s.proxyAgentClose(args, now)
	case "aeof":
		return s.proxyAgentEOF(args, now)
	case "adict":
		// wave7b trace: every terminal reply (not the janitor "OK") gets
		// logged with the query's cid/offset — this is what makes an
		// "armed" (client) without a matching "installed" (server) case
		// attributable instead of inferential: the reply line proves which
		// branch answered, and the pair (installed, done-reply) is then
		// auditable per fingerprint.
		reply := s.proxyAgentDict(args, now)
		if len(reply) != 1 || reply[0] != "OK" {
			cid := ""
			if len(args) > 0 {
				cid = args[0]
			}
			s.logger.Printf("adict reply cid=%s args=%d reply=%q", cid, len(args), strings.Join(reply, "|"))
		}
		return reply
	case "axchg":
		return s.proxyAgentExchange(args, now, extra)
	case "uinit":
		return s.uploadInit(args, now)
	case "u":
		return s.uploadChunk(args, now)
	case "client":
		return s.clientManifest("win", client)
	case "cl":
		return s.clientChunk("win", args, client)
	case "boot":
		return s.clientBootstrap("", client)
	case "boot-proxy":
		return s.clientBootstrap("proxy", client)
	case "boot-ps1":
		return s.clientBootstrap("ps1", client)
	case "pboot":
		return s.clientBootstrapPS("", client)
	case "pboot-ps1":
		return s.clientBootstrapPS("ps1", client)
	case "pboot-proxy":
		return s.clientBootstrapPS("proxy", client)
	case "lazy", "base64":
		return []string{"Automatic remote PowerShell execution is disabled. Download clients manually through client-win/client-linux-amd64/client-linux-arm64/client-darwin-amd64/client-darwin-arm64/client-windows-amd64/client-windows-arm64 endpoints."}
	default:
		if strings.HasPrefix(command, "client-") {
			return s.clientManifest(strings.TrimPrefix(command, "client-"), client)
		}
		if strings.HasPrefix(command, "cl-") {
			return s.clientChunk(strings.TrimPrefix(command, "cl-"), args, client)
		}
		if strings.HasPrefix(command, "clb-") {
			return s.clientBatch(strings.TrimPrefix(command, "clb-"), args, client)
		}
		return []string{"Unknown gdns2tcp command."}
	}
}

func (s *Server) testConnection(args []string) []string {
	// Proxy agents add a leading random label so an intermediate recursive
	// resolver cannot satisfy a liveness probe from cache. The legacy
	// single-argument form remains useful for manual dig diagnostics.
	if len(args) == 2 && args[0] != "" {
		args = args[1:]
	}
	if len(args) != 1 || args[0] == "" {
		return []string{"Empty request. Please repeat."}
	}
	if args[0] == "EnCoDiNg" {
		s.logger.Printf("client supports mixed-case DNS labels; using base64 upload encoding")
		return []string{"base64"}
	}
	if args[0] == "EnCoDiNgZstd" {
		// Transfer-codec negotiation: the client falls back to gzip unless
		// this exact token comes back.  Old servers answer base32 here and
		// the client keeps the classic gzip pipeline.
		s.logger.Printf("client negotiated zstd transfer compression")
		return []string{"zstd-ok"}
	}
	s.logger.Printf("DNS path lowercases labels; using base32 upload encoding")
	return []string{"base32"}
}

// catalogCacheTTL bounds the catalog listing staleness (audit OPT-009).
// Validation is deliberately time-based, not mtime-based: on filesystems
// with coarse (1 s) mtimes an mtime key cannot detect same-second
// mutations, while the TTL guarantees a hard staleness bound everywhere.
const catalogCacheTTL = time.Second

// catalogPagesCached returns the paged data-dir listing. Concurrent
// catalog queries share one ReadDir per TTL window via catalogMu.
func (s *Server) catalogPagesCached() ([]string, error) {
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	now := time.Now()
	if s.catalogValid && now.Sub(s.catalogAt) < catalogCacheTTL {
		return s.catalogPages, nil
	}
	entries, err := os.ReadDir(s.dataDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		// Internal cache/spool files are implementation details, never
		// downloadable artifacts.  Restrict the catalog to regular visible
		// files so an in-progress upload cannot appear as a valid download.
		if strings.HasPrefix(entry.Name(), ".") || !entry.Type().IsRegular() {
			continue
		}
		names = append(names, entry.Name())
	}
	pages := codec.ChunkString(strings.Join(names, ","), codec.TXTChunkSize)
	s.catalogPages = pages
	s.catalogAt = now
	s.catalogValid = true
	return pages, nil
}

func (s *Server) catalog(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "c", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) > 1 {
		return []string{"Incorrect page number."}
	}
	if !s.allowList {
		return []string{"Listing disabled."}
	}
	pages, err := s.catalogPagesCached()
	if err != nil {
		s.logger.Printf("read data dir: %v", err)
		return []string{"Directory listing error."}
	}
	if len(pages) == 0 {
		// An empty data dir must still answer with a well-formed
		// catalog page: an empty TXT character-string parses as "no
		// TXT response" on the client (found by tests/e2e). The
		// existing client regex treats this as a zero-file listing.
		return []string{"Catalog contains 0 pages."}
	}
	if len(payload) == 0 {
		if len(pages) > 1 {
			return []string{fmt.Sprintf("Catalog contains %d pages.", len(pages))}
		}
		return []string{pages[0]}
	}
	page, err := strconv.Atoi(payload[0])
	if err != nil || page < 0 || page >= len(pages) {
		return []string{"Incorrect page number."}
	}
	return []string{pages[page]}
}

func (s *Server) downloadInit(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "dinit", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) < 3 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	if !protocol.ValidSID(sid) {
		return []string{"Invalid transfer id."}
	}
	filename, path, err := s.safePathFromFilenameLabels(payload[1:])
	if err != nil {
		return []string{"Invalid filename."}
	}
	path, err = s.resolveExistingPathWithinDataDir(path)
	if err != nil {
		s.logger.Printf("reject download path %q: %v", filename, err)
		return []string{"Invalid filename."}
	}

	s.mu.Lock()
	if existing, exists := s.downloads[sid]; exists {
		if existing.filename == filename {
			existing.expires = now.Add(transferTTL)
			s.downloads[sid] = existing
			s.mu.Unlock()
			return []string{strconv.Itoa(existing.chunkCount)}
		}
		s.mu.Unlock()
		return []string{"Transfer already exists."}
	}
	s.mu.Unlock()

	info, err := os.Stat(path)
	if err != nil {
		s.logger.Printf("stat download file %q: %v", filename, err)
		return []string{"Error open file."}
	}
	if !info.Mode().IsRegular() {
		return []string{"Error open file."}
	}
	if info.Size() > s.maxDownloadBytes {
		s.logger.Printf("download %q exceeded max size", filename)
		return []string{"Download is too large for this server policy."}
	}
	key, entry, err := s.prepareDownloadCache(path, info, now)
	if err != nil {
		s.logger.Printf("prepare download %q: %v", filename, err)
		if strings.Contains(err.Error(), "limit") {
			return []string{"Download is too large for this server policy."}
		}
		return []string{"Server download preparation error."}
	}

	s.mu.Lock()
	if existing, exists := s.downloads[sid]; exists {
		s.releaseCacheLocked(key)
		if existing.filename == filename {
			existing.expires = now.Add(transferTTL)
			s.downloads[sid] = existing
			s.mu.Unlock()
			return []string{strconv.Itoa(existing.chunkCount)}
		}
		s.mu.Unlock()
		return []string{"Transfer already exists."}
	}
	state := downloadState{
		filename: filename, cacheKey: key, chunkCount: entry.chunkCount,
		encodedSize: entry.encodedSize, sourceSHA256: entry.sha256,
		expires: now.Add(transferTTL),
	}
	s.downloads[sid] = state
	s.mu.Unlock()

	s.logger.Printf("prepared streamed download %q as %s in %d chunks", filename, sid, state.chunkCount)
	s.metrics.DownloadsInitiated.Add(1)
	return []string{strconv.Itoa(state.chunkCount)}
}

func (s *Server) downloadMeta(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "dmeta", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) != 1 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	if !protocol.ValidSID(sid) {
		return []string{"Invalid transfer id."}
	}

	s.mu.Lock()
	state, exists := s.downloads[sid]
	if !exists {
		s.mu.Unlock()
		return []string{"Transfer not found."}
	}
	state.expires = now.Add(transferTTL)
	s.downloads[sid] = state
	s.mu.Unlock()

	return []string{fmt.Sprintf("%d|%s|%d", state.chunkCount, state.sourceSHA256, state.encodedSize)}
}

func (s *Server) downloadChunk(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "d", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) != 2 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	index, err := strconv.Atoi(payload[1])
	if !protocol.ValidSID(sid) || err != nil {
		return []string{"Wrong chunk number."}
	}

	s.mu.Lock()
	state, exists := s.downloads[sid]
	if !exists {
		s.mu.Unlock()
		return []string{"Transfer not found."}
	}
	if index < 0 || index >= state.chunkCount {
		s.mu.Unlock()
		return []string{"Wrong chunk number."}
	}
	state.expires = now.Add(transferTTL)
	s.downloads[sid] = state
	s.mu.Unlock()
	chunk, err := s.readCacheChunk(state.cacheKey, index, now)
	if err != nil {
		s.logger.Printf("read download chunk %s/%d: %v", sid, index, err)
		return []string{"Download cache unavailable."}
	}
	return []string{chunk}
}

// downloadBatch returns up to `count` consecutive chunks starting at `from`,
// each as a separate TXT character-string within a single TXT RR. Combined
// with EDNS0 on the client (advertising a larger UDP buffer), this reduces
// the per-chunk DNS query overhead by a factor of ~batchSize.
func (s *Server) downloadBatch(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "db", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) != 3 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	from, errFrom := strconv.Atoi(payload[1])
	count, errCount := strconv.Atoi(payload[2])
	if !protocol.ValidSID(sid) || errFrom != nil || errCount != nil || from < 0 || count <= 0 {
		return []string{"Wrong chunk number."}
	}
	if count > maxDownloadBatch {
		count = maxDownloadBatch
	}

	s.mu.Lock()
	state, exists := s.downloads[sid]
	if !exists {
		s.mu.Unlock()
		return []string{"Transfer not found."}
	}
	if from >= state.chunkCount {
		s.mu.Unlock()
		return []string{"Wrong chunk number."}
	}
	end := from + count
	if end > state.chunkCount {
		end = state.chunkCount
	}
	state.expires = now.Add(transferTTL)
	s.downloads[sid] = state
	s.mu.Unlock()
	batch, err := s.readCacheChunks(state.cacheKey, from, end, now)
	if err != nil {
		s.logger.Printf("read download batch %s/%d: %v", sid, from, err)
		return []string{"Download cache unavailable."}
	}
	return batch
}

func (s *Server) uploadInit(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "uinit", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) < 6 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	if !protocol.ValidSID(sid) {
		return []string{"Invalid transfer id."}
	}
	total, err := strconv.Atoi(payload[1])
	if err != nil || total <= 0 || total > maxTransferChunks {
		return []string{"Incorrect file length format."}
	}
	chunkSize, err := strconv.Atoi(payload[2])
	if err != nil || chunkSize <= 0 || chunkSize > codec.TXTChunkSize {
		return []string{"Incorrect chunk length format."}
	}
	encoding := strings.ToLower(payload[3])
	// Optional transfer codec suffix ("base64+zstd"): negotiated via the
	// EnCoDiNgZstd probe.  Old clients send the plain encoding and keep
	// the gzip pipeline.  The fingerprint keeps the full wire form so a
	// replayed uinit cannot flip the codec mid-transfer; state.encoding
	// carries the plain payload encoding for the spool decoders.
	wireEncoding := encoding
	uploadCodec := "gzip"
	if base, ok := strings.CutSuffix(encoding, "+zstd"); ok {
		uploadCodec = "zstd"
		encoding = base
	}
	if encoding != "base32" && encoding != "base64" {
		return []string{"Incorrect upload encoding."}
	}
	if s.maxUploadBytes < math.MaxInt64 {
		maxWireLength := codec.MaxEncodedSizeForSource(s.maxUploadBytes)
		if maxWireLength < math.MaxInt64-int64(chunkSize) {
			if int64(total) > (maxWireLength+int64(chunkSize)-1)/int64(chunkSize) {
				return []string{"Upload is too large for this server policy."}
			}
		}
	}
	filename, path, err := s.safePathFromFilenameLabels(payload[4:])
	if err != nil {
		return []string{"Invalid filename."}
	}
	fingerprint := fmt.Sprintf("%s|%d|%d|%s", filename, total, chunkSize, wireEncoding)

	s.mu.Lock()
	if completion, exists := s.uploadCompletions[sid]; exists {
		if completion.fingerprint != fingerprint {
			s.mu.Unlock()
			return []string{"Transfer already exists."}
		}
		// Same sid+fingerprint replay of uinit after the first pass already
		// produced a completion. Report the actual outcome (may be "-1" for
		// success or a diagnostic string if finishUpload failed) instead of a
		// blanket "File already exist." — the latter is a false-positive
		// success signal when finishUpload actually errored and the file is
		// not on disk.
		done := completion.done
		s.mu.Unlock()
		<-done
		return []string{s.uploadCompletionResult(sid)}
	}
	if existing, exists := s.uploads[sid]; exists {
		existing.mu.Lock()
		if existing.fingerprint == fingerprint {
			existing.expires = now.Add(transferTTL)
			existing.mu.Unlock()
			s.mu.Unlock()
			return []string{"Ready to file uploading"}
		}
		existing.mu.Unlock()
		s.mu.Unlock()
		return []string{"Transfer already exists."}
	}
	s.mu.Unlock()
	if _, err := os.Lstat(path); err == nil {
		return []string{"Error. File already exist."}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.logger.Printf("stat upload file %q: %v", filename, err)
		return []string{"Cannot create file."}
	}
	spool, err := os.CreateTemp(s.dataDir, ".gdns2tcp-upload-*.wire")
	if err != nil {
		s.logger.Printf("create upload spool %q: %v", filename, err)
		return []string{"Cannot create file."}
	}

	state := &uploadState{
		spool: spool, bw: bufio.NewWriterSize(spool, 64*1024),
		filename: filename, path: path, spoolPath: spool.Name(),
		fingerprint: fingerprint, total: total, chunkSize: chunkSize, encoding: encoding,
		codec: uploadCodec, nextIndex: 0, received: make(map[int][]byte), expires: now.Add(transferTTL),
	}
	s.mu.Lock()
	if completion, exists := s.uploadCompletions[sid]; exists {
		s.mu.Unlock()
		_ = spool.Close()
		_ = os.Remove(spool.Name())
		<-completion.done
		return []string{s.uploadCompletionResult(sid)}
	}
	if _, exists := s.uploads[sid]; exists {
		s.mu.Unlock()
		_ = spool.Close()
		_ = os.Remove(spool.Name())
		return []string{"Transfer already exists."}
	}
	if len(s.uploads) >= maxConcurrentUploads {
		s.mu.Unlock()
		_ = spool.Close()
		_ = os.Remove(spool.Name())
		return []string{"Too many concurrent uploads."}
	}
	s.uploads[sid] = state
	s.mu.Unlock()

	s.logger.Printf("receiving upload %q as %s in %d chunks", filename, sid, total)
	return []string{"Ready to file uploading"}
}

func (s *Server) uploadChunk(args []string, now time.Time) []string {
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "u", payload, ts, mac, now) {
		return []string{authFailedResponse}
	}
	if len(payload) < 3 {
		return []string{authFailedResponse}
	}
	sid := strings.ToLower(payload[0])
	index, err := strconv.Atoi(payload[1])
	if !protocol.ValidSID(sid) || err != nil {
		return []string{"Wrong chunk number."}
	}
	var builder strings.Builder
	for _, part := range payload[2:] {
		builder.WriteString(dnsToBase64.Replace(part))
	}
	wireChunk := builder.String()

	s.mu.Lock()
	state, exists := s.uploads[sid]
	if !exists {
		if completion, ok := s.uploadCompletions[sid]; ok {
			done := completion.done
			s.mu.Unlock()
			<-done
			return []string{completion.result}
		}
		s.mu.Unlock()
		return []string{"Upload is not initialized."}
	}
	s.mu.Unlock()

	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		return []string{"Upload is not initialized."}
	}
	if index < 0 || index >= state.total {
		state.mu.Unlock()
		return []string{"Wrong chunk number."}
	}
	if len(wireChunk) > state.chunkSize {
		state.mu.Unlock()
		return []string{"Incorrect chunk length format."}
	}

	// Duplicate: already flushed to spool or already buffered — ack silently.
	if index < state.nextIndex || state.received[index] != nil {
		state.expires = now.Add(transferTTL)
		state.mu.Unlock()
		return []string{strconv.Itoa(index)}
	}

	// Accept the chunk: write directly if it's the next sequential one,
	// otherwise buffer it for later flush.
	if index == state.nextIndex {
		if _, err := state.bw.Write([]byte(wireChunk)); err != nil {
			state.closed = true
			spool, spoolPath := state.spool, state.spoolPath
			state.mu.Unlock()
			s.mu.Lock()
			delete(s.uploads, sid)
			s.mu.Unlock()
			_ = spool.Close()
			_ = os.Remove(spoolPath)
			return []string{"Cannot write file."}
		}
		state.nextIndex++
		// Drain any consecutive buffered chunks.
		for {
			buf, ok := state.received[state.nextIndex]
			if !ok {
				break
			}
			if _, err := state.bw.Write(buf); err != nil {
				state.closed = true
				spool, spoolPath := state.spool, state.spoolPath
				state.mu.Unlock()
				s.mu.Lock()
				delete(s.uploads, sid)
				s.mu.Unlock()
				_ = spool.Close()
				_ = os.Remove(spoolPath)
				return []string{"Cannot write file."}
			}
			delete(state.received, state.nextIndex)
			state.nextIndex++
		}
	} else {
		state.received[index] = []byte(wireChunk)
	}

	// All chunks flushed — finalize.
	if state.nextIndex == state.total {
		state.expires = now.Add(transferTTL)
		state.mu.Unlock()
		completion := &uploadCompletion{
			done:        make(chan struct{}),
			fingerprint: state.fingerprint,
			finalIndex:  state.total - 1,
			expires:     now.Add(transferTTL),
		}
		s.mu.Lock()
		if _, still := s.uploads[sid]; !still {
			s.mu.Unlock()
			return []string{"Upload is not initialized."}
		}
		delete(s.uploads, sid)
		s.uploadCompletions[sid] = completion
		s.mu.Unlock()
		if s.finishUploadHook != nil {
			s.finishUploadHook()
		}
		result := func() (r string) {
			defer func() {
				if p := recover(); p != nil {
					r = "Server internal error."
					s.logger.Printf("panic in finishUpload %s: %v", sid, p)
				}
			}()
			return s.finishUpload(sid, state)
		}()
		if result == "-1" {
			s.metrics.UploadsCompleted.Add(1)
		} else {
			s.metrics.UploadsFailed.Add(1)
		}
		s.mu.Lock()
		completion.result = result
		completion.expires = time.Now().UTC().Add(transferTTL)
		close(completion.done)
		s.mu.Unlock()
		return []string{result}
	}

	state.expires = now.Add(transferTTL)
	state.mu.Unlock()
	return []string{strconv.Itoa(index)}
}

func (s *Server) finishUpload(sid string, state *uploadState) string {
	failed := true
	defer func() {
		if failed && state.spool != nil {
			_ = state.spool.Close()
		}
		_ = os.Remove(state.spoolPath)
	}()

	if state.spool == nil || state.bw == nil {
		return "Upload decode error."
	}
	// Flush the buffered spool writes before closing: every upload chunk
	// went through this bufio.Writer (OPT-004) and the decode step below
	// re-reads the file from disk by path. On flush failure the deferred
	// cleanup still closes the raw spool and removes it.
	if err := state.bw.Flush(); err != nil {
		s.logger.Printf("flush upload spool %q: %v", state.filename, err)
		return "Cannot write file."
	}
	if err := state.spool.Close(); err != nil {
		failed = false
		return "Cannot write file."
	}
	state.spool = nil
	failed = false
	protected, err := os.CreateTemp(s.dataDir, ".gdns2tcp-upload-protected-*")
	if err != nil {
		return "Cannot create file."
	}
	protectedPath := protected.Name()
	_ = protected.Close()
	defer os.Remove(protectedPath)
	if _, err := codec.DecodeDNSFile(state.spoolPath, protectedPath, state.encoding); err != nil {
		s.logger.Printf("decode upload %q: %v", state.filename, err)
		return "Upload decode error."
	}
	compressed, err := os.CreateTemp(s.dataDir, ".gdns2tcp-upload-compressed-*")
	if err != nil {
		return "Cannot create file."
	}
	compressedPath := compressed.Name()
	_ = compressed.Close()
	defer os.Remove(compressedPath)
	if err := secure.OpenFile(s.secret, protectedPath, compressedPath); err != nil {
		s.logger.Printf("decrypt upload %q: %v", state.filename, err)
		return "Upload decryption error."
	}
	output, err := os.CreateTemp(s.dataDir, ".gdns2tcp-upload-output-*")
	if err != nil {
		return "Cannot create file."
	}
	outputPath := output.Name()
	_ = output.Close()
	defer func() {
		if failed {
			_ = os.Remove(outputPath)
		}
	}()
	var written int64
	if state.codec == "zstd" {
		written, err = codec.DecompressFileLimitZstd(compressedPath, outputPath, s.maxUploadBytes)
	} else {
		written, err = codec.DecompressFileLimit(compressedPath, outputPath, s.maxUploadBytes)
	}
	if err != nil {
		s.logger.Printf("decompress upload %q: %v", state.filename, err)
		failed = true
		return "Upload decompression error."
	}
	if err := publishNoOverwrite(outputPath, state.path); err != nil {
		s.logger.Printf("publish upload %q: %v", state.filename, err)
		failed = true
		return "Cannot write file."
	}
	// The server itself just mutated the data dir: drop the catalog cache
	// so an upload → list flow sees the new file immediately, without
	// waiting out the TTL (audit OPT-009 — server-side invalidation).
	s.catalogMu.Lock()
	s.catalogValid = false
	s.catalogMu.Unlock()
	failed = false
	s.logger.Printf("stored upload %q from %s (%d bytes)", state.filename, sid, written)
	return "-1"
}

// uploadCompletionResult returns the response string a same-sid+
// fingerprint replay of uinit should return.  The completion.done
// channel must already be closed by the caller.
//
// Historically the server returned a blanket "Error. File already
// exist." here — friendly-looking, but a false-positive whenever the
// first finishUpload actually FAILED (decompress error, size limit,
// publish error): the user saw "already exists" and assumed the file
// was safely on disk, when in fact it was not.  The fix surfaces the
// real diagnostic on failure while preserving the old friendly message
// for the success path (result == "-1"), since the client's uinit
// parser only understands "Ready to file uploading" and treats
// everything else as an error string.
func (s *Server) uploadCompletionResult(sid string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	completion, ok := s.uploadCompletions[sid]
	if !ok {
		return "Error. File already exist."
	}
	if completion.result == "-1" {
		// Success replay: the file is on disk; keep the historical
		// "already exists" phrasing so existing clients (Go + the
		// PowerShell script) surface a sensible message.
		return "Error. File already exist."
	}
	return completion.result
}

func publishNoOverwrite(tmpPath, finalPath string) error {
	if err := os.Link(tmpPath, finalPath); err != nil {
		return err
	}
	return os.Remove(tmpPath)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// prepareClientArtifact publishes only complete metadata. All filesystem
// operations happen outside the transfer mutex and the metadata mutex.
func (s *Server) prepareClientArtifact(cfg ClientArtifactConfig) error {
	artifact, err := s.loadClientArtifact(cfg)
	if err != nil {
		return err
	}
	alias := strings.ToLower(strings.TrimSpace(cfg.Alias))
	s.artifactMu.Lock()
	if artifact.path == "" {
		delete(s.clientArtifacts, alias)
	} else {
		s.clientArtifacts[alias] = artifact
	}
	s.artifactMu.Unlock()
	return nil
}

func (s *Server) loadClientArtifact(cfg ClientArtifactConfig) (clientArtifact, error) {
	alias := strings.ToLower(strings.TrimSpace(cfg.Alias))
	if alias == "" {
		return clientArtifact{}, errors.New("client artifact alias is required")
	}
	if strings.Contains(alias, ".") {
		return clientArtifact{}, fmt.Errorf("invalid client artifact alias %q", alias)
	}
	path := strings.TrimSpace(cfg.Path)
	if path == "" {
		return clientArtifact{}, nil
	}

	f, err := os.Open(path)
	if err != nil {
		if cfg.Required {
			return clientArtifact{}, fmt.Errorf("open client artifact %q: %w", path, err)
		}
		s.logger.Printf("client artifact %s is not configured: %v", alias, err)
		return clientArtifact{}, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		if err == nil {
			err = errors.New("artifact is not a regular file")
		}
		if cfg.Required {
			return clientArtifact{}, fmt.Errorf("stat client artifact %q: %w", path, err)
		}
		s.logger.Printf("client artifact %s is not configured: %v", alias, err)
		return clientArtifact{}, nil
	}
	if info.Size() > s.maxClientArtifactBytes {
		err = fmt.Errorf("client artifact is %d bytes, limit is %d", info.Size(), s.maxClientArtifactBytes)
		if cfg.Required {
			return clientArtifact{}, fmt.Errorf("prepare client artifact %q: %w", path, err)
		}
		s.logger.Printf("client artifact %s is not configured: %v", alias, err)
		return clientArtifact{}, nil
	}
	if s.artifactReadHook != nil {
		s.artifactReadHook(alias)
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		if cfg.Required {
			return clientArtifact{}, fmt.Errorf("hash client artifact %q: %w", path, err)
		}
		s.logger.Printf("client artifact %s is not configured: %v", alias, err)
		return clientArtifact{}, nil
	}
	encodedSize := ((info.Size() + 2) / 3) * 4
	artifact := clientArtifact{
		name:        filepath.Base(path),
		path:        path,
		identity:    info,
		size:        info.Size(),
		mtime:       info.ModTime(),
		sha256:      hex.EncodeToString(hasher.Sum(nil)),
		encodedSize: encodedSize,
		chunkCount:  int((encodedSize + clientChunkSize - 1) / clientChunkSize),
	}
	current, statErr := os.Stat(path)
	final, finalErr := f.Stat()
	if statErr != nil || finalErr != nil || !artifact.unchanged(current) || !artifact.unchanged(final) {
		return clientArtifact{}, errors.New("client artifact changed during refresh")
	}
	s.logger.Printf("client artifact %s configured from %s", alias, path)
	return artifact, nil
}

func (a clientArtifact) unchanged(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && os.SameFile(a.identity, info) &&
		info.Size() == a.size && info.ModTime().Equal(a.mtime)
}

func (a clientArtifact) available() bool {
	info, err := os.Stat(a.path)
	return err == nil && a.unchanged(info)
}

// readEncodedRange Base64-encodes only the raw groups intersecting the
// requested global encoded interval. The allocation is bounded by one DNS
// batch instead of the complete artifact size.
func (a clientArtifact) readEncodedRange(start int64, length int) (string, error) {
	if start < 0 || length <= 0 || start >= a.encodedSize {
		return "", errors.New("invalid artifact range")
	}
	end := start + int64(length)
	if end < start || end > a.encodedSize {
		end = a.encodedSize
	}
	rawStart := (start / 4) * 3
	rawEnd := ((end + 3) / 4) * 3
	if rawEnd > a.size {
		rawEnd = a.size
	}
	f, err := os.Open(a.path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !a.unchanged(info) {
		return "", errors.New("client artifact changed since startup")
	}
	raw := make([]byte, int(rawEnd-rawStart))
	n, readErr := f.ReadAt(raw, rawStart)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return "", readErr
	}
	if n != len(raw) {
		return "", io.ErrUnexpectedEOF
	}
	current, statErr := os.Stat(a.path)
	if statErr != nil || !a.unchanged(current) {
		return "", errors.New("client artifact changed during request")
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	offset := int(start % 4)
	want := int(end - start)
	if offset+want > len(encoded) {
		return "", io.ErrUnexpectedEOF
	}
	return encoded[offset : offset+want], nil
}

// Refreshes are serialized per alias; other artifacts and file transfers
// continue while a replacement binary is being read and hashed.
func (s *Server) lookupClientArtifact(alias string) (clientArtifact, bool) {
	s.artifactMu.Lock()
	path := s.clientArtifactPaths[alias]
	if _, known := s.clientArtifacts[alias]; !known && path == "" {
		s.artifactMu.Unlock()
		return clientArtifact{}, false
	}
	lock := s.artifactLocks[alias]
	if lock == nil {
		lock = &sync.Mutex{}
		s.artifactLocks[alias] = lock
	}
	s.artifactMu.Unlock()
	lock.Lock()
	defer lock.Unlock()
	s.artifactMu.Lock()
	artifact, ok := s.clientArtifacts[alias]
	s.artifactMu.Unlock()
	if ok && artifact.available() {
		return artifact, true
	}
	if path == "" {
		return clientArtifact{}, false
	}
	if err := s.prepareClientArtifact(ClientArtifactConfig{Alias: alias, Path: path}); err != nil {
		s.logger.Printf("client artifact %s refresh: %v", alias, err)
		return clientArtifact{}, false
	}
	s.artifactMu.Lock()
	artifact, ok = s.clientArtifacts[alias]
	s.artifactMu.Unlock()
	return artifact, ok
}

func (s *Server) clientManifest(alias, client string) []string {
	artifact, ok := s.lookupClientArtifact(alias)
	if !ok || artifact.chunkCount == 0 || !artifact.available() {
		s.logger.Printf("client %s requested unavailable artifact %s", client, alias)
		return []string{"Client artifact is not configured."}
	}
	s.logger.Printf("client %s requested artifact %s (%s, %d chunks, sha256 %s)", client, alias, artifact.name, artifact.chunkCount, artifact.sha256)
	return []string{fmt.Sprintf("%s|%d|%s", artifact.name, artifact.chunkCount, artifact.sha256)}
}

func (s *Server) clientChunk(alias string, args []string, client string) []string {
	artifact, ok := s.lookupClientArtifact(alias)
	if !ok || artifact.chunkCount == 0 {
		s.logger.Printf("client %s requested unavailable artifact chunk %s", client, alias)
		return []string{"Client artifact is not configured."}
	}
	if len(args) != 1 || args[0] == "" {
		return []string{"Missing chunk number."}
	}
	index, err := strconv.Atoi(args[0])
	if err != nil || index < 0 || index >= artifact.chunkCount {
		return []string{"Incorrect chunk number."}
	}
	s.mu.Lock()
	s.logClientArtifactProgress(client, alias, artifact, index)
	s.mu.Unlock()
	chunk, err := artifact.readEncodedRange(int64(index*clientChunkSize), clientChunkSize)
	if err != nil {
		s.logger.Printf("client %s requested changed/unavailable artifact chunk %s: %v", client, alias, err)
		return []string{"Client artifact is not configured."}
	}
	return []string{chunk}
}

// clientBatch is the batched counterpart of clientChunk: a single TXT response
// returns up to `count` consecutive client artifact chunks as separate
// character-strings, which the bootstrap script concatenates as-is. Like
// clientChunk it is unauthenticated by design (the artifact endpoints are how
// a fresh host obtains a client before it has the shared secret).
//
// The first character-string in the response is a per-batch SHA-256 digest
// of the concatenated base64 chunks, prefixed with `s:`. The bootstrap
// script verifies this digest before accepting the batch; that lets a
// single UDP-truncated or middlebox-mangled batch be detected and retried
// immediately, instead of surfacing as a final-file SHA mismatch only
// after thousands of batches have already been downloaded.
func (s *Server) clientBatch(alias string, args []string, client string) []string {
	artifact, ok := s.lookupClientArtifact(alias)
	if !ok || artifact.chunkCount == 0 {
		s.logger.Printf("client %s requested unavailable artifact batch %s", client, alias)
		return []string{"Client artifact is not configured."}
	}
	if len(args) != 2 {
		return []string{"Missing chunk number."}
	}
	from, errFrom := strconv.Atoi(args[0])
	count, errCount := strconv.Atoi(args[1])
	if errFrom != nil || errCount != nil || from < 0 || count <= 0 {
		return []string{"Incorrect chunk number."}
	}
	if count > maxDownloadBatch {
		count = maxDownloadBatch
	}
	if from >= artifact.chunkCount {
		return []string{"Incorrect chunk number."}
	}
	end := from + count
	if end > artifact.chunkCount {
		end = artifact.chunkCount
	}
	encoded, err := artifact.readEncodedRange(int64(from*clientChunkSize), (end-from)*clientChunkSize)
	if err != nil {
		s.logger.Printf("client %s requested changed/unavailable artifact batch %s: %v", client, alias, err)
		return []string{"Client artifact is not configured."}
	}
	s.mu.Lock()
	for i := from; i < end; i++ {
		s.logClientArtifactProgress(client, alias, artifact, i)
	}
	s.mu.Unlock()
	chunks := codec.ChunkString(encoded, clientChunkSize)
	sum := sha256.Sum256([]byte(strings.Join(chunks, "")))
	out := make([]string, 0, len(chunks)+1)
	out = append(out, "s:"+hex.EncodeToString(sum[:]))
	out = append(out, chunks...)
	return out
}

// clientBootstrapTemplate is a compact bash script that fetches and verifies
// a client artifact over DNS.  Placeholders:
//   - {{DOMAIN}}  — canonical domain without trailing dot
//   - {{ALIAS}}   — alias-setup line(s)
//   - {{FINISH}}  — chmod+echo or just echo
//
// The script honours $S (DNS server IP, optional) from the environment.
var clientBootstrapTemplate = strings.Join([]string{
	`set -e;D='{{DOMAIN}}'`,
	`{{ALIAS}}`,
	`B=14;P=16;NL=$(printf '\n')`,
	`q(){ for i in 1 2 3;do o=$(dig +short +time=5 +tries=1 +tcp ${S:+@$S} "$1" TXT|tr -d "\"$NL ");[ -n "$o" ]&&{ printf %s "$o";return;};sleep .5;done;return 1;}`,
	`qb(){ for i in 1 2 3;do r=$(dig +short +time=5 +tries=1 +tcp ${S:+@$S} "$1" TXT|tr -d \"|tr "$NL" ' ');d=$(printf %s "$r"|awk '{for(i=2;i<=NF;i++)printf"%s",$i}');[ -n "$d" ]||{ sleep .5;continue;};h=$(printf %s "$r"|awk '{print substr($1,3)}');a=$(printf %s "$d"|shasum -a 256|cut -d" " -f1);[ "$h" = "$a" ]&&{ printf %s "$d";return;};sleep .5;done;return 1;}`,
	`m=$(q "client-$A.$D")||exit 1;NAME=${m%%|*};r=${m#*|};N=${r%%|*};SHA=${r#*|}`,
	`T=$(mktemp -d);i=0;k=0`,
	`while [ $i -lt $N ];do c=$B;[ $((i+c)) -gt $N ]&&c=$((N-i));(qb "$i.$c.clb-$A.$D">"$T/$k"||touch "$T/.e")& i=$((i+c));k=$((k+1));[ $((k%P)) -eq 0 ]&&wait;done;wait`,
	`[ -f "$T/.e" ]&&{ rm -rf "$T";echo fetch failed>&2;exit 1;}`,
	`F=$(mktemp);j=0;while [ $j -lt $k ];do cat "$T/$j">>"$F";j=$((j+1));done;rm -rf "$T"`,
	`base64 -d<"$F">"$NAME" 2>/dev/null||base64 -D<"$F">"$NAME";rm "$F"`,
	`printf "%s  %s\n" "$SHA" "$NAME"|shasum -a 256 -c -||{ rm -f "$NAME";exit 1;}`,
	`{{FINISH}}`,
}, "\n")

// clientBootstrap returns a base64-encoded bash bootstrap script as TXT
// character-strings. The caller decodes and runs it with:
//
//	dig +short +tcp TXT boot.DOMAIN | tr -d '" ' | base64 -d | sh
//
// kind selects the artifact type: "" = file client (auto-detect OS/arch),
// "proxy" = proxy agent, "ps1" = PowerShell client.
func (s *Server) clientBootstrap(kind, client string) []string {
	var aliasSetup, finishLine string
	switch kind {
	case "proxy":
		aliasSetup = `os=$(uname -s|tr A-Z a-z);a=$(uname -m);case "$a" in x86_64|amd64)a=amd64;;aarch64|arm64)a=arm64;;*)echo "unsupported arch: $a">&2;exit 1;;esac;A="client-proxy-$os-$a"`
		finishLine = `chmod +x "$NAME";echo "saved ./$NAME"`
	case "ps1":
		aliasSetup = `A=win`
		finishLine = `echo "saved ./$NAME"`
	default:
		kind = "client"
		aliasSetup = `os=$(uname -s|tr A-Z a-z);a=$(uname -m);case "$a" in x86_64|amd64)a=amd64;;aarch64|arm64)a=arm64;;*)echo "unsupported arch: $a">&2;exit 1;;esac;A="$os-$a"`
		finishLine = `chmod +x "$NAME";echo "saved ./$NAME"`
	}
	domain := strings.TrimSuffix(s.domain, ".")
	script := strings.NewReplacer(
		"{{DOMAIN}}", domain,
		"{{ALIAS}}", aliasSetup,
		"{{FINISH}}", finishLine,
	).Replace(clientBootstrapTemplate)
	s.logger.Printf("client %s requested bootstrap (kind=%s)", client, kind)
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	return codec.ChunkString(encoded, clientChunkSize)
}

// psBootstrapTemplate is the PowerShell equivalent of clientBootstrapTemplate.
// Uses Resolve-DnsName where available, falls back to nslookup -vc.
// Placeholders: {{DOMAIN}}, {{ALIAS}}.
// Honors $S (DNS server IP, optional) from the caller's scope.
//
// Lines that contain PowerShell backtick (`) or embedded double-quotes use
// Go interpreted strings so the backtick (0x60) passes through literally.
var psBootstrapTemplate = strings.Join([]string{
	`$D='{{DOMAIN}}'`,
	`{{ALIAS}}`,
	`$B=14`,
	`$rdn=$null-ne(Get-Command Resolve-DnsName -EA 0)`,
	"function qr($n){if($rdn){$p=@{Name=$n;Type='TXT';TcpOnly=$true;DnsOnly=$true;NoHostsFile=$true;QuickTimeout=$true;EA='Stop'};if($S){$p['Server']=$S};$r=Resolve-DnsName @p;return @(foreach($x in $r){if($x.Strings){$x.Strings}})}$r=if($S){nslookup -vc -type=TXT $n $S 2>$null}else{nslookup -vc -type=TXT $n 2>$null};return @([regex]::Matches(($r-join\"`n\"),'\"([^\"]*)\"')|%{$_.Groups[1].Value})}",
	"function qm($n){for($k=1;$k-le 3;$k++){try{$m=qr $n;if($m.Count){return($m-join\"\")}}catch{};sleep -ms 500};throw \"no TXT for $n\"}",
	"function qb($n){for($k=1;$k-le 3;$k++){try{$m=qr $n;if($m.Count-ge 2){$d=($m|Select -Skip 1)-join\"\";$h=$m[0].Substring(2);$a=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($d))).Replace('-','').ToLower();if($h-eq $a){return $d}}}catch{};sleep -ms 500};throw \"batch failed for $n\"}",
	"$man=qm \"client-$A.$D\";$p=$man.Split('|');[int]$n=$p[1];$name=$p[0];$sha=$p[2].ToLower()",
	`$total=[Math]::Ceiling($n/$B);$b64=[Text.StringBuilder]::new($n*260);$i=0;$j=0`,
	"while($i-lt $n){$c=[Math]::Min($B,$n-$i);[void]$b64.Append((qb \"$i.$c.clb-$A.$D\"));$i+=$c;$j++",
	"if($j%10-eq 0){Write-Host -No(\"`r  $j/$total batches\")}}",
	"Write-Host \"`r  $total/$total done\"",
	`$out=Join-Path(Get-Location)$name`,
	`[IO.File]::WriteAllBytes($out,[Convert]::FromBase64String($b64.ToString()))`,
	"if((Get-FileHash $out -Alg SHA256).Hash.ToLower()-ne $sha){Remove-Item $out -Force;throw \"sha256 mismatch\"}",
	"\"Saved $out\"",
}, "\n")

// clientBootstrapPS returns a base64-encoded PowerShell bootstrap script as
// TXT character-strings. The caller decodes and runs it with:
//
//	iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(
//	  ((Resolve-DnsName pboot.DOMAIN -Type TXT -TcpOnly).Strings -join ""))))
//
// kind: "" = Go file client .exe (auto-detect arch), "ps1" = PS1 script,
// "proxy" = proxy agent .exe.
func (s *Server) clientBootstrapPS(kind, client string) []string {
	var aliasSetup string
	switch kind {
	case "ps1":
		aliasSetup = `$A='win'`
	case "proxy":
		aliasSetup = "$ARCH=switch($env:PROCESSOR_ARCHITECTURE){'ARM64'{'arm64'}default{'amd64'}};$A=\"client-proxy-windows-$ARCH\""
	default:
		kind = "client"
		aliasSetup = "$ARCH=switch($env:PROCESSOR_ARCHITECTURE){'ARM64'{'arm64'}default{'amd64'}};$A=\"windows-$ARCH\""
	}
	domain := strings.TrimSuffix(s.domain, ".")
	script := strings.NewReplacer(
		"{{DOMAIN}}", domain,
		"{{ALIAS}}", aliasSetup,
	).Replace(psBootstrapTemplate)
	s.logger.Printf("client %s requested PS bootstrap (kind=%s)", client, kind)
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	return codec.ChunkString(encoded, clientChunkSize)
}

func (s *Server) logClientArtifactProgress(client, alias string, artifact clientArtifact, index int) {
	now := time.Now().UTC()
	key := client + "|" + alias
	progress, ok := s.clientTransfers[key]
	if !ok {
		if len(s.clientTransfers) >= maxClientTransferState {
			s.logger.Printf("client %s artifact %s: transfer state table full, skipping progress tracking", client, alias)
			return
		}
		progress = clientTransfer{
			seen:       make([]byte, (artifact.chunkCount+7)/8),
			lastBucket: -1,
		}
	}
	progress.lastSeen = now
	byteIndex := index / 8
	if byteIndex < 0 || byteIndex >= len(progress.seen) {
		return
	}
	bit := byte(1 << uint(index%8))
	if progress.seen[byteIndex]&bit != 0 {
		s.clientTransfers[key] = progress
		return
	}
	progress.seen[byteIndex] |= bit
	progress.seenCount++
	total := artifact.chunkCount
	seen := progress.seenCount
	percent := seen * 100 / total
	bucket := percent / 10 * 10
	if seen == 1 || bucket > progress.lastBucket || seen == total {
		s.logger.Printf("client %s artifact %s transfer progress: %d/%d chunks (%d%%)", client, alias, seen, total, percent)
		progress.lastBucket = bucket
	}
	if seen == total {
		s.logger.Printf("client %s artifact %s transfer completed: %s", client, alias, artifact.name)
		delete(s.clientTransfers, key)
		return
	}
	s.clientTransfers[key] = progress
}

func (s *Server) cleanupExpired() {
	now := time.Now().UTC()

	type uploadCleanup struct {
		sid, filename, spoolPath string
		spool                    *os.File
	}
	var expiredUploads []uploadCleanup

	s.mu.Lock()

	for key, progress := range s.clientTransfers {
		if !progress.lastSeen.IsZero() && now.Sub(progress.lastSeen) > clientTransferTTL {
			delete(s.clientTransfers, key)
		}
	}

	for sid, state := range s.uploads {
		if !state.mu.TryLock() {
			continue
		}
		if now.Before(state.expires) {
			state.mu.Unlock()
			continue
		}
		state.closed = true
		expiredUploads = append(expiredUploads, uploadCleanup{
			sid: sid, filename: state.filename,
			spoolPath: state.spoolPath, spool: state.spool,
		})
		state.mu.Unlock()
		delete(s.uploads, sid)
	}

	for sid, state := range s.downloads {
		if now.Before(state.expires) {
			continue
		}
		s.releaseCacheLocked(state.cacheKey)
		delete(s.downloads, sid)
		s.logger.Printf("expired download %q (%s)", state.filename, sid)
	}

	for sid, completion := range s.uploadCompletions {
		select {
		case <-completion.done:
			if !now.Before(completion.expires) {
				delete(s.uploadCompletions, sid)
			}
		default:
		}
	}

	s.evictDownloadCacheLocked(now)

	s.mu.Unlock()

	for _, u := range expiredUploads {
		if u.spool != nil {
			_ = u.spool.Close()
		}
		if err := os.Remove(u.spoolPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger.Printf("remove expired upload spool %q: %v", u.filename, err)
		}
		s.logger.Printf("expired upload %q (%s)", u.filename, u.sid)
	}

	s.proxyCleanupExpired(now)
}

func (s *Server) safePathFromFilenameLabels(labels []string) (string, string, error) {
	filename, err := protocol.DecodeFilenameLabels(labels)
	if err != nil {
		return "", "", err
	}
	return s.safePathFromFilename(filename)
}

func (s *Server) safePathFromFilename(filename string) (string, string, error) {
	if err := protocol.ValidateFilename(filename); err != nil {
		return "", "", err
	}
	path := filepath.Join(s.dataDir, filename)
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(s.dataDir, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("path escapes data dir")
	}
	return filename, clean, nil
}

func (s *Server) resolveExistingPathWithinDataDir(path string) (string, error) {
	realDataDir, err := filepath.EvalSymlinks(s.dataDir)
	if err != nil {
		return "", fmt.Errorf("resolve data dir symlinks: %w", err)
	}
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		return "", fmt.Errorf("resolve path symlinks: %w", err)
	}
	rel, err := filepath.Rel(realDataDir, realPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes data dir")
	}
	return realPath, nil
}

func normalizeDomain(domain string) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimSuffix(domain, ".")
	if err := protocol.ValidateDomain(domain); err != nil {
		return "", err
	}
	return domain + ".", nil
}

// normalizeDomains parses a CSV list of domains — the shape accepted by
// the -domain flag. The first entry is the *canonical* domain (the one
// baked into HMAC signatures via protocol.AuthDomain); every entry
// (including canonical) is added to the accepted-suffix list used by
// hasDomainSuffix / parseCommand to decide whether an inbound QNAME
// belongs to us.
//
// Returns (canonical, all, err). Duplicates are dropped after
// normalization. A single-domain input (no comma) is fully backward
// compatible: canonical == all[0] == normalizeDomain(input).
func normalizeDomains(csv string) (string, []string, error) {
	raw := strings.Split(csv, ",")
	all := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	var canonical string
	for _, r := range raw {
		if strings.TrimSpace(r) == "" {
			continue
		}
		d, err := normalizeDomain(r)
		if err != nil {
			return "", nil, err
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		all = append(all, d)
		if canonical == "" {
			canonical = d
		}
	}
	if canonical == "" {
		return "", nil, errors.New("domain is required")
	}
	return canonical, all, nil
}

// hasAnyDomainSuffix returns (matchedDomain, true) if the QNAME belongs
// to any of the configured accepted domains, or ("", false) otherwise.
// Callers pass the matched suffix on to parseCommand so args are split
// against the *actual* shard the query landed on.
func hasAnyDomainSuffix(name string, domains []string) (string, bool) {
	fqdn := toLowerFast(dns.Fqdn(name))
	best := ""
	for _, d := range domains {
		if fqdn == d || strings.HasSuffix(fqdn, "."+d) {
			if len(d) > len(best) {
				best = d
			}
		}
	}
	if best != "" {
		return best, true
	}
	return "", false
}

func hasDomainSuffix(name, domain string) bool {
	fqdn := toLowerFast(dns.Fqdn(name))
	return fqdn == domain || strings.HasSuffix(fqdn, "."+domain)
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func toLowerFast(s string) string {
	if hasUpper(s) {
		return strings.ToLower(s)
	}
	return s
}

func clientID(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil || host == "" {
		return addr.String()
	}
	return host
}

// parseCommand splits a QNAME into (args, command, ok) against the
// matched domain suffix. Suffix matching and command extraction are
// case-insensitive (resolvers may randomize label case per RFC 5452
// 0x20 or upcase whole labels), but args are returned with their
// original wire case preserved — some args carry base64 payload where
// case is significant. HMAC/session-MAC on the server side lowercase
// args internally for verification.
func parseCommand(name, domain string) ([]string, string, bool) {
	fqdn := dns.Fqdn(name)
	fqdnLower := toLowerFast(fqdn)
	if fqdnLower != domain && !strings.HasSuffix(fqdnLower, "."+domain) {
		return nil, "", false
	}
	// Compute the byte length of the suffix on the wire so we can strip
	// it from the original-case fqdn without accidentally chopping into
	// mixed-case content.
	suffixLen := len(domain)
	if fqdnLower != domain {
		suffixLen++ // account for the leading dot in ".domain"
	}
	prefix := fqdn[:len(fqdn)-suffixLen]
	prefix = strings.TrimSuffix(prefix, ".")
	if prefix == "" {
		return []string{""}, "", true
	}
	labels := strings.Split(prefix, ".")
	if len(labels) == 1 {
		return []string{""}, strings.ToLower(labels[0]), true
	}
	return labels[:len(labels)-1], strings.ToLower(labels[len(labels)-1]), true
}

func splitAuthenticatedArgs(args []string) ([]string, string, string, bool) {
	if len(args) < 2 {
		return nil, "", "", false
	}
	timestamp := args[len(args)-2]
	token := args[len(args)-1]
	if timestamp == "" || token == "" {
		return nil, "", "", false
	}
	payload := args[:len(args)-2]
	if len(payload) == 1 && payload[0] == "" {
		payload = nil
	}
	return payload, timestamp, token, true
}

func safeDouble(value int64) int64 {
	if value > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return value * 2
}

// DefaultSocksMaxConnPerIP is the per-source-IP concurrent-connection cap
// applied on the SOCKS5 listener unless -socks-max-conn-per-ip overrides it.
const DefaultSocksMaxConnPerIP = 32
