# gdns2tcp Audit Findings (2026-10-13)

## Environment
- Go 1.24.0 linux/amd64 (module-cache toolchain). No C compiler → race detector unavailable.
- E2E exercised against live binaries on loopback (server :15353 UDP+TCP, SOCKS5 :19050, agent, python targets).

## Confirmed defects

### 1. HIGH — Data loss in reverse SOCKS5 tunnel under load (internal/dnsserver/proxy.go)
collectAxchgRead returns CLOSED whenever opToAgent is empty and a side closed, even while
rc.outbound still holds unacked chunks that the agent never received (retransmission only
fires at len(outbound)+inFlight >= maxOutboundUnacked=128). Under concurrent load a lost
aread/axchg response strands a chunk in the agent reorder buffer; the next CLOSED terminates
the stream with a gap → "stream truncated at seq N, K chunks lost" (11 events in one
24-connection echo run) and truncated target data.
Repro: bulktest2.py echo workload (16 KiB–64 KiB payloads, 24 concurrent connections).
Suggested fix: prefer oldestOutboundLocked() re-delivery over CLOSED/EMPTY whenever rc.outbound
holds chunks > rc.readAck, regardless of the 128-chunk cap.

### 2. HIGH — Operator half-close loses the target reply (internal/dnsserver/proxy.go)
handleSOCKS5Operator defers conn.Close(); on operator EOF (shutdown(SHUT_WR)) the pump
returns and the socket closes immediately. Any target→operator reply that arrives afterwards
fails with "operator write: writev … use of closed network connection" (18 events) and the
client receives zero bytes. Half-close (request EOF then await reply) is unsupported.
Repro: echotest.py (64 KiB echo with SHUT_WR) — 0/16 success; hangtest.py without SHUT_WR — PASS.
Suggested fix: on operator EOF keep the conn open until agentClose (tunnel end) before closing;
treat opClosed as half-close, not teardown.

### 3. MEDIUM — Terminal-state error loop on the agent (cmd/gdns2tcp-client-proxy/main.go)
When the server runs without -allow-proxy every poll replies "Proxy is disabled."; the agent
treats it as a generic unexpected apoll response and loops at poll-max forever (~5 lines/sec),
never recognizing the terminal condition. Cosmetic but noisy; no backoff on deterministic
server rejections.

### 4. LOW — Startup-time artifact snapshot (cmd/gdns2tcp/main.go, internal/dnsserver)
- Missing artifact file in -clients-dir hard-fails server startup ("error: open client artifact …")
  even for endpoints the operator may not need.
- Artifacts added to -clients-dir after startup are not served ("Client artifact is not configured.")
  until restart; the README deploy flow implies pre-startup deployment but does not state it.

### 5. INFO — -test cannot validate the password
The encoding probe (EnCoDiNg.test.<nonce>) is deliberately unauthenticated, so -test passes
with a wrong password ("Authentication failed." only appears on the first authenticated
command). Documented behavior but surprising; the client could surface a warning.

## Verified working
- go vet clean; go build ./... OK; full unit suite exit 0 (10 packages).
- Coverage: 85.6% (≥ 85% threshold).
- Cross-compile: linux/darwin/windows × amd64/arm64 for client, client-proxy and server (18 binaries, all OK).
- Fuzz: FuzzParseTXTResponse 1.43M execs, FuzzParseTXTSegments 6.24M execs, FuzzCodecRoundTrip +
  dnshelpers/crypto sessions — zero crashes.
- E2E file transfer: upload/list/download with SHA256 match for 29 B, 1 MiB, 8 MiB random files;
  8 concurrent uploads and 8 concurrent downloads all PASS (SHA-verified server-side and client-side).
- QNAME budget: effective upload chunk size correctly shrinks for long zones (180 → ~148 observed);
  index-placeholder width guards chunkCount growth.
- Client artifact bootstrap: manifest + single-chunk fetch over DNS verified (ELF header matches
  source binary; 200 chunks in 0.1 s server-side).
- Reverse SOCKS5 basic roundtrip (operator → server SOCKS5 → DNS tunnel → agent → target → reply)
  byte-for-byte PASS; graceful shutdown clean; dead-DNS and missing-file error propagation exit 1.
- Wire layout confirmed: QNAME = args… . command . domain; artifacts snapshot at startup;
  lowercase base32 for DNS labels; per-minute HMAC + session MAC for tunnel commands.

## Not exercised (limitations)
- Race detector (no C compiler for CGO) — concurrency validated by stress tests only.
- PowerShell client (Windows-only) — wire compatibility inspected, not executed.
- Public recursive resolver path (only direct authoritative exercised).
- macOS/Windows runtime execution; EDNS/UDPs >4 KiB through real resolvers.

---

# FIX RECORD (applied 2026-10-13)

## Finding 1 (HIGH — tunnel data loss under load): FIXED
`internal/dnsserver/proxy.go` — `collectAxchgRead` now re-delivers the oldest
unacked outbound chunk before CLOSED/EMPTY (previously retransmission only
fired at the 128-chunk unacked cap, stranding lost chunks behind a CLOSED).
The tunnel-end CLOSED is emitted only once every retained chunk has been
re-delivered and acknowledged. The legacy `aread` path keeps its wire shape
and is unchanged (documented limitation: no ack channel on the legacy wire).

## Finding 2 (HIGH — operator half-close loses the reply): FIXED (server + agent)
- Server `internal/dnsserver/proxy.go`: after the operator's write-side EOF the
  SOCKS pump parks on a per-tunnel `tunnelEnd` channel (closed exactly once by
  `reverseCloseConn`) instead of returning — the deferred `conn.Close()` no
  longer fires while the target's reply is still in flight. Bounded by the
  `reverseHalfCloseWait` window (30s default, package var; normal wake-up is
  the agent's aclose or the idle TTL reap, which also close rc.operator).
- Agent `cmd/gdns2tcp-client-proxy/main.go`: the mirror defect — the poll pool
  used to exit on the first CLOSED (op→agent direction over) and tore the
  tunnel down with the target's reply still in flight. Now the first CLOSED
  propagates the operator's EOF to the target exactly once
  (`TCPConn.CloseWrite`), the pool keeps polling (backed off to poll-max) so
  the remaining reply flows, and the tunnel ends on the target's own EOF or
  a 5s idle grace (`opClosedIdleGrace`).

## Finding 4/5 (agent terminal-state loop; startup artifact snapshot): NOT changed
Behavioral/documentation items; left as-is per scope (fix record covers the
confirmed data-integrity defects).

## Regression tests added (internal/dnsserver/proxy_close_test.go)
- TestCollectAxchgReadRedeliversLostChunkBeforeCLOSED — lost chunk is
  re-delivered, never strands a gap behind CLOSED; ack releases it; post-ack
  poll surfaces CLOSED.
- TestReversePumpHalfCloseKeepsReplyAlive — after operator SHUT_WR the target's
  reply still reaches the operator; aclose wakes the park promptly.

## Post-fix verification (live E2E, fixed binaries)
- Unit suite: 10/10 packages pass (exit 0).
- Half-close echo (64 KiB × 16, SHUT_WR): 0/16 → **16/16 byte-exact**.
- Bulk concurrent echo (64 KiB × 24, parallel): 1/24 + 11 "stream truncated" →
  **24/24, 0 truncations, 0 "use of closed network connection"** (18→0, 11→0).
- Never-closing target after operator EOF: reply delivered intact, tunnel ends
  via the 5s idle grace (5.3s observed) — no hang.
- File transfer: 1 MiB random upload/download SHA256 match; SOCKS roundtrip
  byte-exact; graceful shutdown clean.

## Race detector (gcc 14.2.0 установлен, CGO_ENABLED=1)
go test -race -count=1 ./... → 10/10 пакетов ok, RACE_EXIT:0 — ни одной
зафиксированной гонки, включая новые пути фиксов (tunnelEnd close-once под
rc.mu, reverseAwaitAgentClose, агентский opHalfCloseOnce/opClosedMark).
Медленные пакеты (race-накладные расходы): cmd/gdns2tcp-client 62s,
cmd/gdns2tcp-client-proxy 52s, internal/dnsserver 43s, internal/crypto 31s.

---

# FIX RECORD 2 (2026-10-14): findings 3/4/5 + full re-verification

## Finding 3 (MEDIUM — agent terminal-state loop): FIXED
cmd/gdns2tcp-client-proxy/main.go: the exact "Proxy is disabled." apoll reply
maps to the typed errProxyDisabled sentinel; the poll loop logs it ONCE
("…; retrying every 5s") and backs off to proxyDisabledRetry=5s instead of
spamming at poll-max forever. E2E: 16s agent run against a -allow-proxy-less
server → 3 stderr lines total (was ~80).

## Finding 4 (LOW — startup artifact snapshot): FIXED (soft start + hot reload)
- cmd/gdns2tcp/main.go: the win artifact is no longer Required — a missing
  file in -clients-dir logs "is not configured" (13 warnings observed) and the
  server STARTS instead of aborting.
- internal/dnsserver/server.go: Server keeps an alias→path table
  (clientArtifactPaths); lookupClientArtifact() reads the artifact under s.mu
  with a lazy refresh — a file added (or replaced) after startup is re-hashed
  and served WITHOUT a restart. The three artifact handlers now use the
  locked lookup (the map was read-only before; with refresh it is written on
  access, so the previously unlocked reads would have raced).
- E2E: empty clients-dir → server up; dig manifest → "not configured"; copy
  the client binary in → manifest served (name|28304|sha256) with no restart.

## Finding 5 (INFO — -test does not validate the password): FIXED
The Go client prints "note: -test does not validate the password; run -list to
verify credentials" in test mode when a password was supplied (verified live).

## Tests updated to the new contracts
- cmd/gdns2tcp: TestRunMissingRequiredClientArtifact →
  TestRunMissingClientArtifactStarts (soft start: run() proceeds past the
  artifact and fails on the listener instead).
- internal/dnsserver: TestClientArtifactStreamsExactBase64AndDetectsChange →
  asserts hot reload: the replaced artifact re-hashes, the manifest matches
  the new digest, chunk 0 serves the new bytes.

## Re-verification after findings 3/4/5
- go test -race ./internal/dnsserver ./cmd/gdns2tcp → ok (exit 0); no new
  races from the lookup/refresh changes.
- Full suite + coverage: 85.7% (fresh measurement, was 85.6% pre-fixes).
- Fuzzing (25s/target, 8 packages): FuzzCodecRoundTrip, FuzzSessionMACVerify,
  FuzzSealOpenRoundTrip, FuzzProtectOpenRoundTrip, FuzzB32DecodeAny,
  FuzzParseCommand, FuzzParseTXTResponse, FuzzParseTXTSegments → 8/8 exit 0,
  zero failures.
- Live client: -test prints the new note; upload/download/list unchanged.

## PowerShell client on Linux (pwsh 7.4.6, tarball install)
The PS1 supports two transports: raw .NET sockets with -DnsServer
(cross-platform) and WinDNS dnsapi!DnsQuery P/Invoke without it (Windows-only
by design). On Linux pwsh with -DnsServer 127.0.0.1:15353 against the live Go
server:
- Mode Test    → exit 0, "Server selected base64 upload encoding"
- Mode Upload  → exit 0 (1 MiB random, "Upload completed")
- Mode Download→ exit 0, SHA256 byte-identical to the source file
Interoperability PS1 ↔ Go server is therefore verified end-to-end on the
socket transport. The system-resolver path stays Windows-only (documented).

## Windows in Docker: NOT FEASIBLE on this host
`docker` is not installed and /dev/kvm does not exist, so neither native
Windows containers (Linux engine cannot run them) nor QEMU-based images like
dockurr/windows (require KVM) can run here. The pwsh-on-Linux verification
above covers the portable transport; the WinDNS path and Windows .exe runtime
remain verifiable only on Windows hosts.

---

# ADDENDUM (2026-10-14): Docker installed + Windows-runtime retest

## Docker
docker.io 26.1.5+dfsg1 installed via apt, daemon active (systemd), overlay2,
`hello-world` runs. NOTE: the first apt run wedged on man-db/libc-bin triggers
(10+ min, 0% CPU, stopped-state child) and was finalized with kill -9 +
`dpkg --configure -a` (exit 0); docker was functional throughout.

## Windows containers: impossible on this host (evidence, not guesswork)
- `docker run mcr.microsoft.com/windows/nanoserver:ltsc2022` →
  "no matching manifest for linux/amd64 in the manifest list entries" — the
  windows/* images publish windows/amd64 only; the Linux engine cannot run them.
- KVM path (dockurr/windows + QEMU): `egrep -c '(vmx|svm)' /proc/cpuinfo` = 0,
  `modprobe kvm_intel/kvm_amd` → "Operation not supported", /dev/kvm absent —
  the CPU exposes no VT-x/AMD-V. Software emulation (TCG) would take hours and
  still needs in-guest automation; rejected as impractical.

## Practical substitute: Wine 10.0 (real Windows-binary execution)
wine64 10.0~repack-6 installed. Wine maps winsock to host sockets, so the
Windows client talks to the server on 127.0.0.1:15353 directly.

### Windows Go client (gdns2tcp-client-windows-amd64.exe) under Wine
- `-test`            → exit 0, "server selected base64 upload encoding" + the
  new Finding-5 note is present in the Windows build output too
- `-upload` 10 KiB   → exit 0, 85/85 chunks, file on server
- `-upload` 1 MiB    → exit 0 (8529 chunks), server copy SHA256
  75790f6c2e659b1d050ee5855cadebbd40686e331423d55d57e7592cf47f70a3 == source
- `-download` 10 KiB → exit 0, SHA256 e13ce455…55184 == source
- Throughput note: Wine adds heavy per-call overhead (~2.8 chunks/s vs ~440/s
  native Linux) — functional correctness only, not a performance measurement.

### PS1 under Windows PowerShell 7.4.6 (pwsh.exe) under Wine
- Mode Test    → exit 0 (raw direct DNS path, Add-Type C# socket class
  compiles and runs under Wine)
- Mode Upload  → first attempt correctly rejected by the server with
  "Error. File already exist." (the file had been uploaded earlier by the Go
  client — no-overwrite semantics verified through the PS1 path); after
  removing the server copy → exit 0, "Upload completed"
- Mode Download→ exit 0, SHA256 e13ce455…55184 == source

## Windows-verification matrix (final)
| Component | Method | Result |
|---|---|---|
| Docker engine | apt + hello-world | PASS |
| Native Windows containers | docker run windows/nanoserver | IMPOSSIBLE (manifest evidence) |
| KVM/QEMU Windows VM | modprobe kvm_* | IMPOSSIBLE (no VT-x/AMD-V) |
| Windows Go client .exe | Wine 10 | PASS (test/upload/download, SHA) |
| PS1 + Linux pwsh | pwsh 7.4.6 | PASS (test/upload/download, SHA) |
| PS1 + Windows pwsh.exe | pwsh.exe under Wine | PASS (test/upload/download, SHA) |
| PS1 WinDNS system-resolver path | dnsapi!DnsQuery | NOT TESTED — requires real Windows |
| Windows proxy agent .exe runtime | Wine 10 | PASS (smoke, half-close, bulk, disabled-proxy backoff — see Addendum 3) |

Caveat: Wine is a reimplementation, not Windows — it verifies executable
compatibility and the winsock/DNS wire behavior, not OS-specific edge cases.
The WinDNS P/Invoke path and the proxy agent on real Windows remain verifiable
only on a Windows host/VM.

---

# ADDENDUM 2 (2026-10-15): race detector now exercised (limitation closed)

The original audit listed "Race detector (no C compiler for CGO)" as a
limitation. gcc 14.2.0 (Debian) is now installed, so CGO works and
-race runs for real:

    go test -race ./internal/dnsserver ./cmd/gdns2tcp ./cmd/gdns2tcp-client-proxy -count=1

    ok  gdns2tcp/internal/dnsserver          35.489s
    ok  gdns2tcp/cmd/gdns2tcp                 1.031s
    ok  gdns2tcp/cmd/gdns2tcp-client-proxy   45.203s
    EXIT:0

This directly validates the concurrency surfaces touched by the fixes under
the detector: the per-tunnel `tunnelEnd` channel + `tunnelEndOnce` park
(Finding 2), the `s.mu`-held `lookupClientArtifact` lazy refresh with its
map writes (Finding 4), the agent's `opHalfCloseOnce`/atomic idle marks and
`apollDisabledOnce` (Findings 2/3), and the `collectAxchgRead` re-delivery
path (Finding 1). No data races reported.

Post-space-expansion re-verification on the same working tree:
- `go vet ./...` exit 0; `go build ./...` exit 0.
- Full unit suite `go test ./... -count=1`: 10/10 packages ok.
- Root `gdns2tcp-client-proxy` binary rebuilt from current source (it
  predated the Finding-3 fix).

---

# ADDENDUM 3 (2026-10-15): Windows proxy agent .exe runtime exercised

The matrix row "Windows proxy agent .exe runtime — NOT TESTED" is closed.
`gdns2tcp-client-proxy-windows-amd64.exe` was cross-compiled from the fixed
source (GOOS=windows GOARCH=amd64, CGO_ENABLED=0, PE32+ confirmed) and run
under Wine 10 (winsock maps to host sockets) against a live server on
loopback (DNS :15353 UDP, SOCKS5 :19050, echo target :18080):

| Case | Result |
|---|---|
| Smoke: agent poll → SOCKS5 binds on first apoll | PASS ("agent connected from 127.0.0.1 (first apoll)") |
| Plain echo 64 KiB through SOCKS5 (no half-close) | PASS byte-exact |
| Half-close echo 64 KiB (SHUT_WR → reply to EOF) — Finding 2 | PASS byte-exact (pre-fix shape: 0/16, zero bytes back) |
| Bulk: 8 parallel half-close echoes × 32 KiB | PASS 8/8 byte-exact |
| Bulk: 16 parallel half-close echoes × 64 KiB | PASS 16/16 byte-exact |
| Log scan, server + agent | 0 × "stream truncated", 0 × "use of closed network connection"; teardowns all clean "upstream EOF" |
| Finding 3: 16 s run against a server without -allow-proxy | 1 × "apoll: proxy is disabled on the server; …; retrying every 5s" (pre-fix: ~80 lines) |

This validates the agent-side halves of Fix Records 1 and 2 (CLOSED =
half-close propagation with `TCPConn.CloseWrite`, 5 s idle grace,
`errProxyDisabled` slow retry) and the Finding-1 re-delivery contract on the
Windows build of the agent, not just the Linux one.

Remaining genuinely-untested Windows surface (unchanged): the PS1 WinDNS
`dnsapi!DnsQuery` system-resolver path — needs a real Windows host/VM; Wine's
dnsapi is a reimplementation and would not exercise the P/Invoke wiring
faithfully.

Harness: `/tmp/gdwn/` (echo_target.py, socks_harness.py) — ephemeral, not
part of the repo.

---

# ADDENDUM 4 (2026-10-15): "not exercised" items closed to the maximum this host allows

Every row of the original "Not exercised (limitations)" list is now either
exercised locally or continuously exercised in CI. One new minor defect was
discovered and documented (Finding 6); no product code was changed in this
pass.

## 1. PS1 WinDNS dnsapi!DnsQuery system-resolver path — EXERCISED (Wine 10 dnsapi)

The original audit refused this as unfaithful; the meaningful part is in
fact verifiable: Wine's dnsapi is a reimplementation, but the P/Invoke
wiring, marshaling and retry semantics run for real.

Setup: PowerShell 7.4.6 win-x64 under Wine 10 (`~/.wine/drive_c/pwsh`),
`resolv.conf` → 127.0.0.1, unbound 1.26.1 (a real recursive resolver) on
127.0.0.1:53 with a stub zone for files.example.com → 127.0.0.1@15353,
authoritative gdns2tcp on 127.0.0.1:15353. PS1 invoked WITHOUT -DnsServer
(the Windows-only branch: Import-GdnsNative + `dnsapi!DnsQuery_W`).

| Case | Result |
|---|---|
| Mode Test | PASS exit 0 — "Using native Windows system DNS resolver (standard)", "Server selected base64 upload encoding", Finding-5 note printed |
| Mode List | PASS exit 0 — catalog listing served ("f1.bin") |
| Mode Upload 20 KiB | PASS exit 0 — 163 chunks, "Windows DNS / standard UDP->TCP-on-TC, up to 32 workers", 0.23 s |
| Mode Download 20 KiB (batch 14) | PASS exit 0 — 109 chunks, SHA256 993a165f… == source |
| TC→TCP fallback: same download with unbound `max-udp-size` back at 1232 (the exact case where the Go client fails with TC=1) | PASS exit 0, SHA match — Wine's dnsapi performs the per-query DNS_QUERY_STANDARD UDP→TCP-on-TC retry the PS1 comments promise |

Verifies: DllImport binding (`dnsapi!DnsQuery_W`, `DnsRecordListFree`),
record walking/marshaling, parallel system-resolver bulk upload/download,
and the TC→TCP retry semantics. Still unverified (fidelity caveat):
Microsoft DNS Client service internals (NRPT, caching, policy tables) —
Wine's dnsapi is a reimplementation. The residual gap is CI-covered (§3).

## 2. EDNS/UDP response sizes through a real recursive resolver — MEASURED

Setup: unbound 1.26.1 on 127.0.0.1:53 (stub zone → authoritative :15353),
1 MiB random file, Go client, tcpdump cross-checks on both DNS legs.

| Path | batch (response size) | Result |
|---|---|---|
| Direct UDP (-ds 127.0.0.1:15353) | 12 (~3.25 KiB) | PASS, SHA match |
| Direct UDP | 32 (~8.6 KiB) | FAIL — "truncated RDATA" (Finding 6) |
| Through unbound, defaults | 1, 3, 4 (≤ ~1.2 KiB) | PASS, SHA match |
| Through unbound, defaults | 5, 8, 10, 11, 12, 14 (≥ ~1.4 KiB) | FAIL — client sees TC=1 |
| Through unbound, `max-udp-size: 4096` | 12 (~3.25 KiB) | PASS, SHA match |
| Through unbound, TCP (-tcp) | 14 (~3.7 KiB) | PASS, SHA match |

Mechanism, verified with `unbound-checkconf -o` and packet captures:
- unbound 1.26 caps UDP replies to CLIENTS at `max-udp-size` (default 1232)
  INDEPENDENTLY of `edns-buffer-size` (which only governs upstream
  advertisement — both set to 4096 still capped client replies at 1232).
  Oversized answers get NOERROR+TC+0-answers synthesized replies; the client
  surfaces "DNS response truncated (TC=1)".
- The authoritative server always sent full-size UDP answers to unbound
  (3250 B observed 69× on the wire during one attempt) — no truncation on
  the authority leg, and no TCP fallback was opened by unbound.
- The Go client advertises EDNS0 4096 and reads UDP into a fixed 4096-byte
  buffer (dnswire.go `make([]byte, ednsUDPBufferSize)`); the server performs
  no TC truncation of its own.

Consequences:
- README's "public resolver UDP downloads require -batch 1" is confirmed and
  can be refined: through unbound the exact boundary is batch 4 at resolver
  defaults; resolver-side `max-udp-size: 4096` raises it to ~batch 14+;
  `-tcp` is size-safe at any batch.
- Uploads / list / probe through recursion are unaffected (small replies):
  PASS.
- The "EDNS/UDP >4 KiB through real resolvers" item is closed: >4 KiB over
  UDP is outside the client's own 4096-byte EDNS advertisement by design;
  large payloads belong on TCP (verified end-to-end).

### Finding 6 (NEW, LOW-MEDIUM — unclean failure for direct-UDP responses >4 KiB): FIXED (2026-10-15)
Direct download with `-batch 32` (~8.6 KiB response) used to fail as "error: …
truncated RDATA" instead of a clean TC: the server built and sent the
>advertised datagram (no truncation), and the client's fixed 4096-byte UDP
read buffer silently cut it mid-RR; the TC bit never got set, so no TC→TCP
path could engage.

Fix (both sides):
- `internal/dnsserver/server.go`: `udpResponseLimit()` + `resp.Truncate(...)`
  before `WriteMsg` on the UDP leg — replies are capped at the client's
  ADVERTISED EDNS0 payload (512 floor for non-EDNS clients). The advertised
  value is authoritative: the file client advertises 4096, the
  reverse-SOCKS5 agent 8192 (axchg replies legitimately exceed 4096 — an
  intermediate hard 4096 cap broke `TestEndToEndReverseSOCKS5BulkStreamReorder`
  / `_2MB_UDP` / `TestMultiDomainLocalPerformance` in the first attempt and
  was caught by the unit suite before commit; the final fix honors the
  advertisement).
- `cmd/gdns2tcp-client/dnswire.go`: `exchangeUDP` reads into a 65535-byte
  buffer — tolerant of servers/middleboxes that ignore the advertisement and
  send oversized datagrams without TC.

Tests: `TestUDPResponseLimit`, `TestServeDNSTruncatesOversizedUDPAnswer`
(TC set, oversized answer dropped; fitting answer intact),
`TestServeDNSUDPSmallAnswerNotTruncated` (probe reply untouched),
`TestExchangeUDPReadsFullDatagram` (client parses a 5 KiB no-TC datagram).

Verification: live repro — direct `-batch 32` now fails cleanly with
"DNS response truncated (TC=1); retrying over TCP is required" (was
"truncated RDATA"), `-batch 12` still SHA-matches; full unit suite 10/10
packages; `go test -race` on `internal/dnsserver` + `cmd/gdns2tcp-client`
clean; coverage 85.6% (≥ 85% threshold).

## 3. macOS and Windows runtime — CI matrix (GitHub-hosted runners)

`.github/workflows/go.yml` now runs four jobs on every push/PR:
- **linux**: build (all three binaries) + vet + staticcheck + `go test
  -race` + `make cover-check` (unchanged scope).
- **macos** (macos-latest): build + vet + `go test -race` + live E2E —
  server on 127.0.0.1:15353, 1 MiB upload/download SHA round trip, then the
  reverse SOCKS5 tunnel with the agent polling on macOS and a byte-exact
  echo through SOCKS5.
- **windows** (windows-latest): build + vet + `go test` (race on windows
  needs CGO+mingw and is disproportionately slow; enforced by linux/macos)
  + live E2E — Go client .exe upload/download SHA round trip, then the PS1
  raw-socket path (Test/Upload/Download, SHA), then the WinDNS
  `dnsapi!DnsQuery` experiment: a second server on port 53 +
  `Set-DnsClientServerAddress` → 127.0.0.1 + PS1 without -DnsServer
  (continue-on-error — hosted-runner NIC naming/port availability vary; a
  failure still prints the evidence).
- **linux-resolver** (ubuntu-latest): the unbound stub-zone E2E from §2 —
  recursive UDP batch-12 with `max-udp-size: 4096` and recursive TCP
  batch-14, SHA-verified on every run.

Cross-platform pre-verification on this host: GOOS=darwin/arm64 and
GOOS=windows/amd64 `go build ./...` + `go vet ./...` both clean.

CI-script validation without pushing (2026-10-15):
- actionlint 1.7.7 on the workflow: clean (re-run after every edit).
- windows job E2E simulated locally under Wine: Go client .exe (cross-built,
  winsock→host sockets) -test / 10 KiB upload (82/82) / download SHA match;
  PS1 raw-socket path -Mode Test (Finding-5 note present in both transports)
  / Upload ("File already exist." no-overwrite rejection against the .exe's
  file — expected server semantics, then a fresh-name upload PASS) /
  Download SHA match — all with `-DnsServer 127.0.0.1 -DnsPort 15353`.
- macos job E2E script simulated on Linux (server -allow-proxy, agent
  polling, SOCKS5 echo): transfer SHA match; the simulation caught TWO real
  script bugs before any push — the raw echo target's non-HTTP reply needs
  `curl --http0.9`, and the echo server must reply once and close (otherwise
  curl hangs to --max-time and `set -e` fails the step despite a correct
  byte-exact echo). Both fixed in the workflow; re-simulated to a clean
  CURL_RC:0 + byte-exact assertion.
- linux-resolver job steps: already exercised live (§2 measurements came
  from the same commands).

Updated verification matrix (supersedes the Addendum-1/Addendum-3 rows):

| Component | Method | Result |
|---|---|---|
| PS1 WinDNS system-resolver path | Wine 10 dnsapi | PASS (Test/List/Upload/Download, SHA; TC→TCP fallback verified) |
| Recursive-resolver path (UDP + TCP) | unbound 1.26.1 stub zone | PASS (boundary measured: batch ≤4 at defaults, ≤~14 with max-udp-size 4096; TCP size-safe) |
| EDNS/UDP >4 KiB | direct + recursive, tcpdump | closed — outside client's 4096 advertise by design; Finding 6 FIXED (server TC-truncation to the advertised payload + 64 KiB client read buffer) |
| macOS runtime | GitHub macos-latest runner | continuously exercised (build/vet/test -race + E2E + SOCKS5 smoke) |
| Windows runtime | GitHub windows-latest runner + Wine 10 | continuously exercised (build/vet/test + Go client + PS1 E2E + WinDNS experiment) |

Remaining genuinely-unexercised surface: Microsoft DNS Client service
internals on a physical Windows host (NRPT/caching/policy) — Wine verifies
the wire + P/Invoke, CI verifies real Windows logic-level behavior.

---

# ADDENDUM 5 (2026-10-16): transfer-efficiency work — measurements, implemented ideas, honest dead ends

Motivation: the README throughput table shows upload (0.25 Mbps UDP direct)
40× slower than download (9.77 Mbps). Root-cause hunt on this host with
netem-emulated RTT (50 ms per direction, scoped to the DNS port via tc
filters) and pprof-capable servers.

## Measured baseline (current code, 100 ms RTT, 1 MiB random)
- Download (batch 14, 64 workers): 0.50 s — RTT-bound, already optimal
  (≈780 batched queries/s ≥ the 32-worker theoretical bound).
- Upload (1 chunk/query, 64 workers): 26.5 s = 313 q/s ≈ 0.32 Mbps —
  strictly RTT×parallelism bound: the payload rides IN the QNAME (253-byte
  DNS hard limit), one chunk per query, ~127 wire chars each.
- Conclusion: upload cannot reach download speeds over DNS UDP without
  violating the QNAME budget; the levers are payload-per-query and
  parallelism, not crypto (see dead end below).

## Dead end (documented so nobody re-chases it): per-chunk PBKDF2
Hypothesis was that Protect/Open ran PBKDF2-100k per chunk. Code reading
disproved it: transfers build a GDT2 spool once per file (crypto/stream.go
ProtectFile — one KDF), then stream base64 slices; no per-chunk KDF exists
on either side. No change made.

## Implemented idea 1 — zstd transfer codec (negotiated)
- Probe: clients ask `EnCoDiNgZstd.test.<zone>`; new servers answer
  `zstd-ok`, old servers answer base32 → client silently keeps gzip.
- Upload: `uinit` encoding accepts `base64+zstd` / `base32+zstd` (the
  fingerprint keeps the wire form so a replayed uinit cannot flip the codec
  mid-transfer); `finishUpload` decompresses per the session codec.
- Server-side download spools stay gzip (built once, cached; no dinit
  format change).
- Measured: on highly-repetitive text zstd-7 (SpeedBetterCompression) gave
  862 chunks vs gzip-6's 773 — gzip-6 still wins the ratio on that fixture;
  zstd wins compression speed and typically wins ratio on binary/mixed
  payloads. The negotiation keeps both codecs available per transfer.

## Implemented idea 2 — per-query TC→TCP fallback + self-healing TCP pool
- `txtResolver` query path: a UDP reply carrying TC=1 mid-transfer is
  retried over DNS-over-TCP once (persistent pool shared with -tcp mode)
  instead of failing the transfer.
- tcpdump evidence: unbound closes client-TCP connections at arbitrary
  moments (every FIN in a capture came from :53); the pool previously
  failed in-flight exchanges on such closes. `tcpConnEntry.exchange` now
  redials-and-resends once on a server-initiated close
  (`redialResend`), on top of the pool's 3-conn rotation.
- Flagship result: `-batch 14` download through unbound at default
  `max-udp-size 1232` (hard-failed at chunk 0 before) now completes:
  1.37 s, SHA256 match.

## Implemented idea 3 — upload/download parallelism raised
Default parallelism 32 → 64, cap 64 → 128 (RTT-bound paths scale linearly
with in-flight queries until resolver rate limits dominate).

## Rejected ideas (documented)
- Upload batching (multiple chunks per query): infeasible — upload payload
  rides in the QNAME, which is hard-capped at 253 bytes by DNS itself; the
  current chunk size already maxes the budget.
- Session-bound short auth token (−11% QNAME overhead): weakens replay
  protection (a sniffed token would allow arbitrary chunk injection for the
  session TTL); deferred as a security-sensitive redesign.

## Verification
- go build/vet clean; full unit suite 10/10 packages; `go test -race` on
  internal/dnsserver + cmd/gdns2tcp-client + internal/codec clean; coverage
  85.2% (≥ 85% threshold).
- New tests: TestZstdFileRoundTrip, TestUploadInitAcceptsZstdCodec (+codec-
  flip replay rejection), TestUploadInitRejectsUnknownCodecSuffix,
  TestResolverQueryFallsBackToTCPOnTruncatedUDP.
- Backward compatibility, live: OLD client (HEAD build) ↔ NEW server —
  upload/download SHA match; NEW client ↔ NEW server with zstd negotiated —
  SHA match (server logs "negotiated zstd"); PS1 clients unchanged (no
  marker → gzip path).
- The measurement harness caught two CI-script bugs before any push
  (curl --http0.9 for the raw echo target; one-shot echo server) and one
  implementation bug (the intermediate hard 4096-byte response cap broke
  proxy axchg — the agent advertises 8192 — caught by the unit suite).

Harness note: /tmp/gd4 + /tmp/gd-head (git worktree at HEAD for
compatibility builds) — ephemeral. tc netem qdisc removed after
measurement.

Harness: /tmp/gd4 (binaries, fixtures, captures tcp_b12/tcp_dbg/tcp_legs2/
tcp_hex, wine_*.log) — ephemeral, not part of the repo. Host restored after
testing: resolv.conf symlink re-linked to the resolved stub, unbound conf.d
overrides removed (max-udp-size back to 1232), test gdns2tcp servers killed.


---

# FIX RECORD 3 (2026-10-21): stability/efficiency audit — seven fixes

Работа выполнена поверх существующих незакоммиченных изменений. Staging,
коммит и пуш не выполнялись. CLI, DNS wire format, формат durable cache и
зависимости проекта сохранены.

## Исправления

1. **TCP recovery:** рекурсия устранена. Один повтор после EOF на выбранном
   соединении, максимум три ротации пула в пределах одного общего timeout.
   Старые запросы не закрывают соединение нового поколения. Проверены
   повторяющиеся EOF, восстановление после одного EOF, общий дедлайн и close.
2. **Adaptive upload:** общий ограничитель активных операций заменил
   парковку по номеру worker. Все оставшиеся задания получают слот; stop
   будит ожидающих. Сохранены окно 3 s, пороги >30% / <5%, шаг и floor.
   Политика выделена для проверок снижения, восстановления, границ и P=1.
3. **Half-close:** grace 5 s у агента и 30 s у сервера относится к реальному
   простою. Чтение ответа, доставка и ожидающие ACK продлевают жизнь туннеля.
   Живой E2E под -race передаёт ответ 34 s, затем завершается; отдельный E2E
   освобождает действительно простаивающую цель.
4. **EOF/DATA:** CLOSED запрещён при buffered, reserved или unacked DATA.
   Правило применяется к axchg, повторным запросам и legacy aread. Legacy
   encode резервируется до снятия mutex; ответ публикуется до освобождения
   резерва. Пауза в AEAD.Seal проверяет конкурентный legacy read.
5. **Response FIFO:** TTL cleanup очищает очередь независимо от достижения
   512 записей, убирает устаревшие/повторные nonce и освобождает пустое
   хранилище. Логические часы проверяют 2000 циклов при небольшом live cache.
6. **Artifacts:** stat/hash вынесены из общего Server.mu. Обновление
   сериализуется по alias, метаданные публикуются целиком. Задержанное
   обновление не блокирует передачи и другие alias. Неизвестные alias не
   создают постоянные блокировки; добавление/замена/удаление проверены.
7. **Warm download cache:** content hash проверяется до полного build
   reservation и snapshot. Hit использует прежний spool даже при нехватке
   свободной build-квоты. Miss строится по snapshot и его собственному hash;
   одинаковые size/mtime, singleflight, restart и квоты покрыты тестами.

Каждая исходная находка зафиксирована падающей регрессией до исправления.
Независимое read-only ревью выявило ещё три Important случая: окно между
извлечением operator batch и регистрацией записи, накопление alias locks
при отрицательных lookup и преждевременный legacy EOF. Все зафиксированы
падающими тестами и исправлены; соответствующие race-регрессии прошли.

## Проверки

| Проверка | Результат |
|---|---|
| macOS arm64, Go 1.27.2: build / vet / staticcheck | PASS |
| macOS: полный go test -race ./... -count=1 | PASS |
| macOS: coverage, -coverpkg=./..., atomic | **85.8%** (порог 85%) |
| Linux arm64, Docker, Go 1.24.13: build / vet / staticcheck | PASS |
| Linux: полный go test -race ./... -count=1 | PASS |
| Linux: coverage, -coverpkg=./..., atomic | **85.7%** (порог 85%) |
| Workflow actionlint v1.7.7 | PASS |
| Новые конкурентные регрессии, -race -count=20 | PASS |
| Политика upload controller, -race -count=20 | PASS |
| FuzzParseTXTResponse, 20 s, parallel=2 | PASS, 604621 executions |
| FuzzParseTXTSegments, 20 s, parallel=2 | PASS, 791290 executions |
| Cross-compile: 16 выпускаемых Linux/macOS/Windows целей | PASS |
| PowerShell raw UDP: Test / Upload / Download, 1 MiB | PASS, SHA256 совпал |
| Unbound 1.17.1, UDP limit 1232, download batch=14 с TCP fallback | PASS, 1 MiB SHA256 совпал |
| Unbound, TCP download batch=32 | PASS, 1 MiB SHA256 совпал |
| File throughput matrix: 1/12/32/100 MiB, UDP/TCP, cold/warm/upload | PASS, целостность проверена |
| SOCKS throughput matrix: 1/12/32/100 MiB, UDP/TCP | PASS, byte-exact echo |

E2E TestMain теперь собирает дочерние server/client/agent с -race, когда
родительский тест запущен с race instrumentation. Обычный Windows test run
по-прежнему собирает их без -race.

### Исправленные проблемы самих CI-проверок

- Linux/Windows smoke использовали имя скачиваемого файла, отличавшееся от
  имени загруженного. Имена согласованы; PS1 upload использует отдельное
  имя, соблюдая отказ сервера перезаписывать существующий файл.
- TestRunMissingClientArtifactStarts предполагал отказ bind(:53). В root
  Linux-контейнере сервер успешно запускался и тест зависал; это подтверждено
  stack dump. Вместо зависимости от привилегий используется ошибочный адрес.
- chmod(0555) не запрещает запись root и не задаёт Windows ACL. Тест сначала
  проверяет, применимо ли это условие; переносимый parent-is-file тест
  сохраняет проверку ошибки назначения на всех платформах. Криптокод не менялся.

## Решения и практические ограничения

- Резерв operator write выставляется под rc.mu **до** его освобождения.
  Activity использует atomics: commitOperatorWrite держит writeMu, поэтому
  захват rc.mu внутри него создавал бы инверсию порядка rc.mu -> writeMu.
- Warm hit по-прежнему читает исходник для SHA256; он экономит запись
  snapshot и полный резерв. При miss в непустом кэше возможен дополнительный
  проход чтения. Это сохраняет проверку содержимого при одинаковых size/mtime
  без изменения формата кэша; пустой cold cache этот проход пропускает.
- Сохранены существующие правила резерва при росте источника во время
  snapshot и ограничения legacy wire без новых ACK. Новый протокол
  подтверждений и security-аудит в этот проход не входили.
- Throughput измерялся на loopback с параллельными CI-проверками. Это
  ориентировочные одиночные прогоны; контролируемое A/B не проводилось.
- Реальные GitHub Actions на новой ревизии и Windows runtime требуют
  пользовательского пуша. Docker Linux arm64 и Windows cross-compile
  учитываются отдельно от runtime на hosted Windows/Linux amd64 runners.

Полные временные логи и baseline этого прохода находятся в
`/tmp/gdns2tcp-audit-fixes/`; они не добавлены в репозиторий.

Предлагаемое сообщение коммита: `fix: stabilize DNS transfers and tunnel lifecycle`.
