# gdns2tcp — Comprehensive Performance, Efficiency, Stability & Architecture Optimization Audit

Date: 2026-10-16 · Independent second-pass optimization audit
Environment: 8-core Linux host, Go 1.24 (go.mod), loopback networking,
unbound 1.26.1 for recursion tests, `tc netem` for RTT emulation (removed
after measurement). Repository state: working tree at `a9739ec` plus the
uncommitted reliability/perf work described in `audit-findings.md`
(Addenda 1–5). No production code was modified during this audit; all
experiments ran against temporary builds (`/tmp/gd4`, git worktree
`/tmp/gd-head` at HEAD for compatibility builds).

Previous audit cross-reference: `audit-artifacts/audit-findings.md`
(Addenda 1–5; a file named `GDNS2TCP_AUDIT_REPORT.md` does not exist in the
repository — the referenced report is `audit-findings.md`). All five
original findings are FIXED and verified; this audit deliberately does not
repeat them and focuses on efficiency, architecture, and stability gaps.

---

## A. Executive summary

gdns2tcp is in better shape than its README suggests: measured local
throughput is **89–164 Mbps download / 16–22 Mbps upload** for file
transfers and **26–47 Mbps** for the reverse SOCKS5 tunnel (echo,
bidirectional). The README table (0.25 Mbps upload) reflects an old build
or different conditions and misrepresents the current code. The client
streams downloads through a disk-backed resume spool: a 100 MiB download
peaks at **26.7 MB RSS**. Wire primitives (AEAD seal/open, session MAC,
QNAME join) execute in 0.1–0.4 µs and are irrelevant to end-user
throughput.

The dominant remaining costs are, in measured order:

1. **Client allocation churn from per-query scratch buffers** —
   `exchangeUDP` allocates a 65 535-byte read buffer per DNS query:
   **77.24 GB of allocation traffic (64.1 % of all client allocations)**
   over the benchmark matrix (~1.2 M queries), plus 4.18 % CPU in
   `memclrNoHeapPointers`. A `sync.Pool` removes nearly all of it
   (OPT-001).
2. **Per-chunk `strings.NewReplacer` construction** on the upload path —
   **14.07 GB (11.7 % of allocations)** for what must be a package-level
   variable (OPT-002, `dnsSafeChunk`, main.go:1217).
3. **Per-query UDP socket churn** — `exchangeUDP` dials a fresh UDP socket
   per query; syscalls are 44.6 % of client CPU (OPT-003).
4. **The server is transport-bound, with one reducible cost** — sendmsg
   (58 %) + recvmsg (24 %) of server syscalls are the irreducible price of
   one DNS round trip per chunk; the reducible parts are per-chunk spool
   writes (`write` = 17 % of server syscalls during uploads) and per-chunk
   `ReadAt` on the serving path (OPT-004/005).
5. **Reverse SOCKS5 UDP throughput decays with transfer size** —
   46.6 Mbps (1 MiB echo) → 25.8 Mbps (100 MiB), a measured −45 % whose
   root cause is not yet isolated (OPT-008, investigation).
6. **The sustained-download decode pipeline performs 4 disk passes** per
   file (spool write, spool read, two temp rewrites) — RSS-safe but
   I/O-heavy; a single-pass streaming decoder for `-no-resume` is the
   architectural option (OPT-010).

Two brainstormed ideas were **rejected on evidence**: per-chunk PBKDF2 does
not exist (the spool design already derives keys once per file via
`ProtectFile`), and upload batching is physically impossible (upload
payload rides in the 253-byte QNAME). One idea was **deferred on
correctness grounds**: a session-scoped short auth token would trade replay
protection for ~11 % more QNAME payload.

## B. Current architecture assessment

Strengths (each verified by measurement or code citation):

- **Streaming where it matters.** Downloads write received batches to a
  disk-backed resume spool and decode in a streaming file-to-file
  pipeline; uploads build a GDT2 container once per file (`ProtectFile` —
  one PBKDF2) and stream base64 slices. 100 MiB downloads peak at 26.7 MB
  RSS — memory is O(1) in file size.
- **The reverse SOCKS5 tunnel is a genuinely optimized design.** A single
  bidirectional `axchg` command carries both directions per DNS round
  trip; 96/32/12 worker tiers are selected by path type (direct/recursive ×
  UDP/TCP); an error-rate-driven controller scales active workers on a 3 s
  ticker (min workers/8, step workers/8); AEAD sealing uses pooled
  destination buffers; reorder buffers are bounded (workers × 4);
  half-close is handled with a 5 s idle grace.
- **The server download cache** builds a spool once per file (streaming,
  with reservation accounting) and serves slices via `ReadAt` with LRU +
  TTL eviction.
- **Wire primitives are pooled and lean** where the authors already
  looked: `SealChunkTo` (16 B/op), `hmacPool` on the session path,
  `toLowerFast` on the server, `JoinNameFast`.

Limitations (each backed by a measurement or precise citation in E/J):

- The client's UDP transport creates and destroys a socket per query and
  allocates a 64 KiB read buffer per query — the two largest measured
  inefficiencies in the codebase (OPT-001/003).
- Three per-query allocation sources survive on hot paths where pooled or
  non-allocating precedents already exist in the same repo (`NewReplacer`
  per chunk, `strings.ToLower` in `AuthToken`, `hmac.New` per token)
  (OPT-002/004/007).
- The download decode pipeline rewrites the payload through three temp
  files before the output appears — 4 disk passes per download (OPT-010).
- Reverse SOCKS5 bulk throughput over UDP decays ~45 % between 1 MiB and
  100 MiB echoes; the cause is unisolated (OPT-008).
- A few server hot paths do per-chunk work the data layout makes
  batchable: upload spool `write` per ~127-byte chunk, per-chunk `ReadAt`
  when serving batches, `catalog` `ReadDir` per query (OPT-004/005/009).

## C. Measured performance baseline

All numbers were measured on the audit host (8 cores, loopback, Go 1.24)
with the current working tree. The `bench_e2e` matrices use an embedded
`dns.Server` on `127.0.0.1:0` (0 ms RTT — no resolver, no loss).

### C.1 Existing micro-benchmarks (`go test -bench -benchmem`)

| Benchmark | ns/op | B/op | allocs/op |
|---|---|---|---|
| protocol.JoinName | 109.4 | 64 | 1 |
| protocol.JoinNameFast | 66.6 | 64 | 1 |
| protocol.SessionMAC | 360.8 | 112 | 7 |
| protocol.VerifySessionMAC | 368.5 | 112 | 7 |
| proxy.SealChunk | 231.0 | 144 | 2 |
| proxy.SealChunkTo | 189.3 | 16 | 1 |

Protocol primitives are 2–3 orders of magnitude below any transport cost;
none of them are optimization targets.

### C.2 File-transfer matrix (`-tags bench_e2e -run TestThroughputMatrix`, PASS, 174 s)

| Size | Transport | Download cold | Download warm | Upload |
|---|---|---|---|---|
| 32 MiB | TCP | 2.18 s / **123.2 Mbps** | 1.64 s / **163.7 Mbps** | 12.29 s / **21.8 Mbps** |
| 100 MiB | UDP | 9.41 s / **89.2 Mbps** | 6.73 s / **124.6 Mbps** | 52.95 s / **15.8 Mbps** |
| 100 MiB | TCP | 40.78 s | — | — |

(1/12 MiB rows are in the matrix log; the headline: current code delivers
89–164 Mbps download and 16–22 Mbps upload at zero RTT. The README's
0.25 Mbps upload is stale by ~2 orders of magnitude for loopback; under
netem-emulated 100 ms RTT the current code is RTT-bound at 313 q/s ≈
0.32 Mbps of wire — see Addendum 5.)

### C.3 Reverse SOCKS5 echo matrix (`-tags bench_e2e -run TestReverseSocksThroughput`, PASS, 284 s)

| Size | DNS transport | Tunnel throughput | Per direction |
|---|---|---|---|
| 1 MiB | UDP | **46.64 Mbps** | 23.32 |
| 1 MiB | TCP | 11.68 Mbps | 5.84 |
| 12 MiB | UDP | 33.87 Mbps | 16.93 |
| 12 MiB | TCP | 13.18 Mbps | 6.59 |
| 32 MiB | UDP | 27.93 Mbps | 13.96 |
| 32 MiB | TCP | 11.45 Mbps | 5.73 |
| 100 MiB | UDP | **25.77 Mbps** | 12.88 |
| 100 MiB | TCP | 14.30 Mbps | 7.15 |

Measured decay: UDP echo throughput drops 45 % from 1 MiB to 100 MiB
(OPT-008). TCP is flat but ~2.2× slower than UDP — consistent with the
32-worker cap and per-conn head-of-line behavior documented in the agent
tuning comments.

### C.4 Server CPU profiles (pprof, `-pprof-addr`)

Upload burst — 3 × concurrent 12 MiB uploads (10 s window, 11.61 s
samples ≈ 1.16 cores):

| Symbol | flat | note |
|---|---|---|
| internal/runtime/syscall.Syscall6 | 31.4 % | sendmsg 2.0 s (58 %), recvmsg 0.82 s (24 %), **write 0.60 s (17 %)**, read 0.02 s, unlinkat 0.01 s |
| strings.ToLower | 4.57 % (0.91 s cum) | per-query auth/parse lowering |
| miekg/dns packDomainName + UnpackDomainName | ≈ 5.6 % cum | DNS message packing/unpacking |
| runtime.mallocgc | 11.7 % cum | allocation pressure |

Download burst — 6 × concurrent 12 MiB downloads (6 s window, 2.49 s
samples ≈ 0.41 cores — the server is **not** saturated by serving):

| Symbol | flat | note |
|---|---|---|
| syscall.Syscall6 | 40.96 % | UDP send/recv + per-chunk `ReadAt` |
| miekg/dns.packTxtString | 4.42 % | TXT answer packing |
| subtle.ConstantTimeCompare | 1.20 % | per-query auth |

Interpretation: the server's per-query UDP send/recv is the irreducible
cost of the transport (one DNS round trip per chunk by design). The
reducible syscall is the per-chunk spool write (~29 K write syscalls of
~127 B per 12 MiB upload — 17 % of server syscalls during uploads).
`mallocgc` at 11.7 % cum during uploads points at per-query message
allocation (miekg) plus batch string building.

### C.5 Client CPU and allocation profiles (`-tags bench_e2e … -cpuprofile/-memprofile`, 103.65 s wall, ~1.2 M queries)

CPU (384.88 s samples ≈ 3.7 cores):

| Symbol | flat | note |
|---|---|---|
| syscall.Syscall6 | **44.6 % (171.6 s)** | per-query socket churn (dial/connect/send/recv/close) + spool I/O |
| runtime.memclrNoHeapPointers | 4.18 % (16.1 s) | zeroing the per-query 64 KiB read buffers |
| strings.ToLower | 3.45 % (13.28 s cum) | protocol.AuthToken 6.68 s (client) + dnsserver.toLowerFast 6.33 s (test-harness server side) |
| sha256.blockSHANI | 1.16 % | per-chunk HMAC + file SHA verification |
| runtime.scanobject + findObject | 4.9 % | GC work driven by the allocation profile below |

Allocations (alloc_space, **120.54 GB total** for the matrix):

| Symbol | alloc_space | share |
|---|---|---|
| **cmd/gdns2tcp-client.exchangeUDP** | **77.24 GB** | **64.1 %** — the 65 535-byte read buffer allocated per query |
| strings.(*Replacer).build | 14.07 GB | 11.7 % — `strings.NewReplacer` constructed per upload chunk (`dnsSafeChunk`, main.go:1217) |
| strings.(*Builder).grow | 3.58 GB | QNAME construction |
| internal/protocol.AuthToken (cum) | 7.54 GB | per-query HMAC token, incl. `sha256.New` 1.21 GB (a fresh hasher per query) |
| strings.(*Builder).Write | 2.61 GB | |
| miekg/dns packBufferWithCompressionMap | 2.15 GB | |

The 64 KiB buffer and the per-query socket are both direct consequences of
`exchangeUDP`'s dial-per-query design (dnswire.go:184-200): each call does
`net.DialTimeout` → `conn.Write` → `conn.Read(buf 65535)` → `conn.Close`.
Go's UDP `Dial` allocates a socket and performs a connect syscall per
query; a persistent connected socket amortizes all of it.

### C.6 Memory and resource behavior

- 100 MiB download (`-no-resume`): **peak RSS 26 668 KB** (sampled at
  10 Hz via /proc/<pid>/status VmHWM) — the spool design keeps the client
  O(1) in file size; memory is not a scaling risk for downloads.
- Server: 6 concurrent 12 MiB downloads keep server CPU at ~0.41 cores —
  serving capacity is far from saturation; per-query RTT remains the
  system bottleneck by design.
- Reverse SOCKS5: 96 worker goroutines per UDP tunnel + reorder buffers
  (workers × 4 × up to 5 600 B payloads ≈ 2.1 MB worst case per tunnel) —
  bounded and modest for the throughput delivered, but it scales linearly
  per tunnel (OPT-012).

### C.7 Recursion-path behavior (unbound 1.26.1, `max-udp-size` 1232)

- `-batch 14` download through recursion: hard TC failure at chunk 0
  before the working-tree fix; **1.37 s / SHA-match after** the per-query
  TC→TCP fallback (Addendum 5).
- tcpdump FIN/RST attribution: all client-TCP closes came from unbound —
  motivating the self-healing `redialResend` in the TCP pool.
- Under an artificial 100 ms authority-leg delay (netem), unbound TCP-retry
  churn produced ephemeral-port exhaustion — an environment artifact, but
  it demonstrates the client now survives resolver conn churn far longer
  than before (progress moved from chunk 0 to chunk 448+ even under that
  pathology). See OPT-003 for the durable mitigation.

## D. Complete optimization inventory

| ID | Title | Category | Priority | Complexity | Risk |
|---|---|---|---|---|---|
| OPT-001 | Pool the 64 KiB UDP read buffers in `exchangeUDP` | Performance | Critical | Low | Low |
| OPT-002 | Hoist per-chunk `strings.NewReplacer` to a package var | Performance | High | Low | Low |
| OPT-003 | Persistent UDP socket (per-worker) instead of dial-per-query | Performance | High | Medium | Medium |
| OPT-004 | Buffer the server upload spool (bufio around `state.spool`) | Performance | Medium | Low | Low |
| OPT-005 | One `ReadAt` per batch in `readCacheChunks` | Performance | Medium | Low | Low |
| OPT-006 | hmacPool for `AuthToken`/`VerifyAuth` on the file-transfer path | Efficiency | Medium | Low | Low |
| OPT-007 | Non-allocating lowercase in client auth/QNAME construction | Efficiency | Low | Low | Low |
| OPT-008 | Isolate the SOCKS UDP bulk-throughput decay (46.6→25.8 Mbps) | Performance/Stability | High | Medium (investigation) | — |
| OPT-009 | Cache `catalog()` directory listing (mtime-keyed) | Efficiency | Low | Low | Low |
| OPT-010 | Single-pass streaming decode for `-no-resume` downloads | Architecture | Medium | Medium | Medium |
| OPT-011 | Adaptive upload parallelism (error-rate driven, mirror agent) | Performance/Scalability | Medium | Medium | Low |
| OPT-012 | Cross-tunnel worker sharing / footprint scaling for many SOCKS tunnels | Scalability | Low | Medium | Medium |
| OPT-013 | Re-measure and republish the README throughput table | Docs/Accuracy | Medium | Low | — |
| OPT-014 | PS1 client: document negotiation fallbacks (zstd/TC features are Go-only) | Docs/Compat | Low | Low | — |
| OPT-015 | Evaluated and rejected: manual DNS response packing (miekg replacement) | Rejected | — | — | — |

## E. Detailed technical recommendations

### OPT-001 — Pool the 64 KiB UDP read buffers in `exchangeUDP`

- **Category:** Performance. **Priority:** Critical. **Confidence:** High.
- **Affected files/functions:** `cmd/gdns2tcp-client/dnswire.go:184-200`
  (`exchangeUDP`; the same sizing is inherited by the TCP fallback read).
- **Current implementation:** every DNS query allocates
  `make([]byte, 65535)` for the response read, uses it once, and drops it
  to GC.
- **Identified limitation:** measured **77.24 GB of allocation traffic
  (64.1 % of all client allocations)** across the benchmark matrix
  (~1.2 M queries, 120.54 GB total), plus 4.18 % CPU in
  `runtime.memclrNoHeapPointers` zeroing those buffers, plus the GC
  pressure visible as `scanobject`+`findObject` (4.9 %).
- **Proposed optimization:** a package-level `sync.Pool` of 65 535-byte
  buffers; `get()` at function entry, `put()` on every exit path
  (including error paths; if the buffer escapes into the TC fallback,
  transfer ownership instead of pooling).
- **Technical rationale:** the buffer is pure scratch with a strictly
  bounded lifetime inside one exchange; pooling eliminates ~64 % of client
  allocation traffic with no semantic change. The repo already uses this
  exact idiom (agent `SealChunkTo` pooled dst, `hmacPool`).
- **Evidence:** client `-memprofile` (C.5) and `-cpuprofile`
  (`memclrNoHeapPointers` 16.1 s).
- **Expected benefits:** −64 % client alloc_space, reduced GC CPU, lower
  latency variance under load.
- **Estimated gain:** allocation reduction is arithmetic (77 GB → ~0);
  wall-clock gain is bounded by the GC share and not separately measured —
  expected low single-digit % on loopback, more meaningful under memory
  pressure.
- **Implementation complexity:** Low. **Regression risk:** Low.
- **Compatibility impact:** none (internal scratch memory).
- **Trade-offs:** buffers must not escape the exchange call frame (audit
  all return paths).
- **Validation strategy:** matrix re-run with `-memprofile`; `go test
  -race ./cmd/gdns2tcp-client`; full suite.
- **Status: IMPLEMENTED (2026-10-16).** Pool added in `dnswire.go`
  (`udpResponseBufs`); `exchangeUDP` now returns the view plus a release
  func, and `queryOnce` releases after `parseTXTResponse` (the only
  consumer — the parse copies into a fresh string). Measured on the same
  matrix: client alloc_space **120.54 GB → 22.78 GB (−81.1 %)**;
  `exchangeUDP` cum 78.46 GB → **1.45 GB** (the remainder is per-dial
  socket churn — exactly the OPT-003 target). Full suite + `-race` on
  protocol/client/dnsserver clean; coverage 85.3 %.

### OPT-002 — Hoist per-chunk `strings.NewReplacer` to a package var

- **Category:** Performance. **Priority:** High. **Confidence:** High.
- **Affected files/functions:** `cmd/gdns2tcp-client/main.go:1216-1222`
  (`dnsSafeChunk`).
- **Current implementation:** `dnsSafeChunk` builds a new
  `strings.NewReplacer("+", "_", "/", "-", "=", "")` on **every call** —
  once per uploaded chunk. The server side already hoists the inverse
  mapping (`dnsToBase64`, `internal/dnsserver/server.go:52`).
- **Identified limitation:** `strings.(*Replacer).build` = **14.07 GB**
  (11.7 % of all client allocations) over the matrix. Replacer
  construction is non-trivial per call; the table is a compile-time
  constant.
- **Proposed optimization:** one line — package-level
  `var dnsSafeReplacer = strings.NewReplacer(...)`; `strings.Replacer` is
  documented safe for concurrent use.
- **Evidence:** client `-memprofile` (C.5).
- **Expected benefits:** removes 11.7 % of client allocation traffic and
  per-chunk construction CPU on the upload path.
- **Estimated gain:** allocation share measured; wall-clock effect small
  (upload is RTT-bound) but the fix is free.
- **Implementation complexity:** Low (one line).
  **Regression risk:** Low. **Compatibility impact:** none.
  **Trade-offs:** none identified.
- **Validation strategy:** `go test ./cmd/gdns2tcp-client/ -count=1`;
  matrix re-run with `-memprofile`; SHA-compare the resulting GDT2 spool
  for a fixed input against pre-change output.
- **Status: IMPLEMENTED (2026-10-16).** Hoisted as `dnsSafeReplacer`
  package var in `main.go`. Measured: `strings.(*Replacer).build`
  disappeared from the allocation profile (**14.07 GB → 0**).

### OPT-003 — Persistent UDP socket (per-worker) instead of dial-per-query

- **Category:** Performance. **Priority:** High. **Confidence:** Medium-High.
- **Affected files/functions:** `cmd/gdns2tcp-client/dnswire.go:184-200`
  (`exchangeUDP`), its call sites in the `txtResolver` worker pool.
- **Current implementation:** each query performs
  `net.DialTimeout("udp", …)` → write → read → close. Across the matrix
  that is ~1.2 M socket create/destroy cycles; syscalls are 44.6 % of
  client CPU (`Syscall6` 171.6 s), and ephemeral-port churn was directly
  observed to exhaust ports under a pathological resolver (C.7).
- **Identified limitation:** socket setup/teardown per query wastes CPU,
  adds latency jitter, and consumes ephemeral ports at a rate that can
  outrun recycling under resolver-pathology conditions.
- **Proposed optimization:** a small UDP socket pool keyed by
  (resolver address, timeout class): one persistent connected UDP socket
  per download worker (mirroring the existing TCP pool design), each
  serving one in-flight query at a time with `SetReadDeadline` per
  exchange. On timeout, the socket is discarded and replaced — a timed-out
  socket may later receive the late answer, which must never be delivered
  to the next query. TC→TCP fallback semantics unchanged.
- **Technical rationale:** a connected UDP socket turns each exchange into
  send+recv (2 syscalls) instead of socket+connect+send+recv+close (5+);
  it also removes per-dial allocations and stabilizes source ports.
- **Evidence:** C.5 syscall profile; C.7 port-exhaustion observation.
- **Expected benefits:** a meaningful cut of the 44.6 % syscall share on
  the client; lower per-query latency variance; port-exhaustion immunity
  on long recursive-path transfers.
- **Estimated gain:** modeled — ~3 of 5+ syscalls saved per query;
  wall-clock gain on loopback expected single-digit %, larger on the
  recursion path and under concurrency.
- **Implementation complexity:** Medium (pool lifecycle, error paths,
  deadline handling). **Regression risk:** Medium (late-answer poisoning
  must be excluded by socket replacement on timeout).
- **Compatibility impact:** none on the wire; identical query semantics.
- **Trade-offs:** long-lived sockets hold FDs (bounded by worker count);
  the TCP pool already establishes the acceptability of that trade-off.
- **Validation strategy:** existing dnswire tests plus a new test
  injecting a delayed duplicate answer (assert the next exchange never
  sees it); matrix A/B with `-cpuprofile` comparing Syscall6 share;
  netem 50 ms loopback A/B.
- **Status: IMPLEMENTED (2026-10-16).** `udpPool` in `dnswire.go`
  (checkout design: one socket per in-flight query — semantically
  identical to the old dial-per-query but reusing sockets; timeout or I/O
  error DISCARDS the socket so a late answer can never serve the next
  query; `txtResolver` lazily creates it mirroring `exchangeTCP`, and
  `close()` releases idle sockets). **Measured matrix A/B:**
  `syscall.connect` — 28.56 s (21.0 % of client syscall time) → **0
  samples**; combined Phase 1+2 process CPU on the identical matrix
  **384.9 s → 214.5 s (−44 %)**. New permanent test
  `TestUDPPoolTimeoutDoesNotPoisonNextExchange` pins the
  discard-on-timeout semantics (race-clean, 3×); a live
  connection-refused scenario surfaced through the pool with the same
  error text as before (error semantics preserved).

### OPT-004 — Buffer the server upload spool (bufio around `state.spool`)

- **Category:** Performance. **Priority:** Medium. **Confidence:** High.
- **Affected files/functions:** `internal/dnsserver/server.go`
  (`uploadChunk` / uploadState spool writes; `uploadFinalize` flush).
- **Current implementation:** each accepted chunk issues a small
  `Write` on the upload spool file (~127 B payload per write; ~29 K write
  syscalls per 12 MiB upload).
- **Identified limitation:** measured **17 % of server syscalls during
  uploads** (write 0.60 s of 3.45 s syscall time, C.4) spent on tiny
  writes; page-cache write amplification scales with chunk rate.
- **Proposed optimization:** wrap the per-upload spool in a `bufio.Writer`
  (e.g., 64 KiB); flush on upload completion, on session abort, and before
  any path that reads the spool back. Bounded memory: one 64 KiB buffer
  per active upload session.
- **Technical rationale:** batching ~500 tiny writes per buffer slashes
  syscall count; the server already batches on the download side
  (`buildDownloadCache` streams through a buffered writer pattern).
- **Evidence:** C.4 upload profile (`syscall.write` 17 %).
- **Expected benefits:** fewer syscalls and less kernel time per upload;
  upload is client-RTT-bound today, so the wall-clock gain appears under
  multi-session load and low-latency links.
- **Estimated gain:** modeled — write syscalls ~99 % eliminated per
  upload; wall-clock gain concentrated in concurrent/low-RTT regimes.
- **Implementation complexity:** Low. **Regression risk:** Low-Medium
  (must guarantee flush ordering with finalize/abort and error paths).
- **Compatibility impact:** none (server-local buffering).
- **Trade-offs:** up to 64 KiB buffered per active upload; crash window
  widens by one buffer (acceptable for spool semantics — an aborted upload
  is discarded anyway).
- **Validation strategy:** upload E2E with pprof syscall attribution
  before/after; interrupted-upload test (kill client mid-upload; assert no
  partial garbage affects other sessions); full dnsserver suite.
- **Status: IMPLEMENTED (2026-10-16).** `bufio.Writer` (64 KiB) added to
  `uploadState`; every spool write goes through it under `state.mu` — the
  write path is strictly sequential by design (out-of-order chunks wait in
  `state.received` and drain through `nextIndex`), which is what makes
  buffering correct here. `finishUpload` now flushes before closing the
  raw spool (the decode step re-reads the file by path); abort paths
  intentionally discard without flushing. Live E2E: 15 MiB / 124 096
  chunks uploaded at 9.1 MB/s, then downloaded with a SHA match.

### OPT-005 — One `ReadAt` per batch in `readCacheChunks`

- **Category:** Performance. **Priority:** Medium. **Confidence:** High.
- **Affected files/functions:** `internal/dnsserver/cache.go:462-510`
  (`readCacheChunks`, called per `downloadBatch` query).
- **Current implementation:** the serving loop issues one `ReadAt` per
  chunk (`codec.TXTChunkSize` = 254 B) — a batch of 14 costs 14 separate
  pread syscalls on a contiguous file region, then re-copies bytes into
  per-chunk strings.
- **Identified limitation:** contiguous data read in 254 B syscalls;
  syscall count scales with `batchSize` per query and with q/s.
- **Proposed optimization:** a single `ReadAt` of
  `(end-from) × TXTChunkSize` into one pooled scratch buffer, then slice
  per-chunk strings from it. The spool is written contiguously by design
  (`buildDownloadCache`), so contiguity is already guaranteed.
- **Technical rationale:** 1 syscall replaces N; the per-chunk string
  copies remain (they are the wire payload) but the kernel-side fan-out
  disappears.
- **Evidence:** C.4 download profile — Syscall6 40.96 % includes these
  preads; the server is not CPU-saturated today, so the gain is
  capacity headroom rather than latency.
- **Expected benefits:** −(batchSize−1) syscalls per batch query; better
  multi-session scaling headroom.
- **Estimated gain:** modeled; measurable as a syscall-count delta under
  a fixed load.
- **Implementation complexity:** Low. **Regression risk:** Low.
- **Compatibility impact:** none.
- **Trade-offs:** one scratch buffer per batch query (pool it — the
  OPT-001 idiom — to avoid recreating the same anti-pattern).
- **Validation strategy:** dnsserver suite; E2E download SHA checks;
  syscall-count comparison under a fixed download load.
- **Status: IMPLEMENTED (2026-10-16).** One contiguous `ReadAt` per batch
  into a pooled scratch buffer (`cacheScratchPool`, sized for the
  documented 32-chunk batch cap with headroom; oversized batches fall
  back to a direct allocation). Per-chunk short-read semantics preserved
  (middle-chunk shortfall → `io.ErrUnexpectedEOF`); payloads still copied
  out as strings. A batch of 14 now costs 1 pread instead of 14; live
  batch-14 download SHA-verified.

### OPT-006 — hmacPool for `AuthToken`/`VerifyAuth` on the file-transfer path

- **Category:** Efficiency. **Priority:** Medium. **Confidence:** Medium-High.
- **Affected files/functions:** `internal/protocol/session.go`
  (`sessionMAC` already pools hashers) vs `internal/protocol/protocol.go`
  (`AuthToken`/`VerifyAuth`, hot per query on the file path).
- **Current implementation:** `AuthToken` allocates a fresh hasher/HMAC
  per query (`sha256.New` 1.21 GB in the client alloc profile; `AuthToken`
  cum 7.54 GB including the ToLower cost addressed in OPT-007).
- **Identified limitation:** per-query hasher allocation on both client
  and server for a fixed-pattern MAC computation, while the same package
  already pools hashers on the session path.
- **Proposed optimization:** apply the existing `hmacPool` pattern to the
  query-auth path (both directions); keep `Reset()` discipline identical
  to `sessionMAC`.
- **Evidence:** client `-memprofile` (C.5); server `mallocgc` 11.7 % cum
  during uploads (C.4).
- **Expected benefits:** removes ~2 allocations per query on each side;
  contributes to the server's mallocgc share.
- **Estimated gain:** allocation-count arithmetic; wall-clock small
  (MAC ≈ 0.36 µs of an RTT-bound query).
- **Implementation complexity:** Low. **Regression risk:** Low.
- **Compatibility impact:** none (byte-identical output; the existing
  `TestSessionMAC*` tests demonstrate the pool pattern is output-stable).
- **Trade-offs:** none.
- **Validation strategy:** protocol suite; matrix `-memprofile` A/B.
- **Status: IMPLEMENTED (2026-10-16).** `AuthToken` rewritten on the
  `session.go` pool pattern (`authTokenPool` keyed by secret) with the
  message built incrementally into a pooled buffer (no `strings.Join`, no
  per-call `[]string`, no per-call `hmac.New`). Measured: `AuthToken` cum
  **7.54 GB → 0.48 GB (−94 %)**; `sha256.New` 1.21 GB → 0.
  **Wire-format safety:** new permanent tests
  `TestAuthTokenMatchesReference` and
  `TestAuthTokenConcurrentMatchesReference` pin the pooled rewrite to the
  byte-exact output of a reference implementation of the old code across
  mixed-case base64 payloads, uppercase commands, Unicode fallbacks
  (with and without ASCII uppercase), `|`-inside-arg join semantics, and
  secret rotation; `-race` clean on 8 goroutines × 2 secrets.

### OPT-007 — Non-allocating lowercase in client auth/QNAME construction

- **Category:** Efficiency. **Priority:** Low. **Confidence:** Medium.
- **Affected files/functions:** `internal/protocol/protocol.go`
  (`AuthToken` — `strings.ToLower` calls measured at 6.68 s of client CPU
  in the matrix); the server already ships the optimized `toLowerFast`
  (`internal/dnsserver/server.go`), which the client profile also showed
  (6.33 s, test-harness side).
- **Current implementation:** per-query `strings.ToLower` allocations in
  token/domain normalization on the client.
- **Identified limitation:** `strings.ToLower` allocates when the string
  contains any uppercase; on a per-query path this is measurable
  (3.45 % ToLower share, half of it client-side).
- **Proposed optimization:** port the server's `toLowerFast` (ASCII-fast
  path, in-place when no uppercase present) into a shared internal package
  and use it in `AuthToken`/domain normalization on the client.
- **Evidence:** client `-cpuprofile` peek (C.5 note).
- **Expected benefits:** removes most of the client-side ToLower
  allocations and ~1–3 % CPU on query-heavy runs.
- **Estimated gain:** bounded by the measured 6.68 s of 384.88 s samples
  (~1.7 %); Low priority accordingly.
- **Implementation complexity:** Low. **Regression risk:** Low.
- **Compatibility impact:** none (identical output).
- **Trade-offs:** small code duplication unless placed in a shared
  package.
- **Validation strategy:** protocol unit tests; matrix A/B.
- **Status: IMPLEMENTED (2026-10-16), subsumed by the OPT-006 rewrite.**
  The client-side per-query lowering lived inside `AuthToken`
  (`hasUpper`-guarded `strings.ToLower` per command and per arg — the
  upload path fed it mixed-case base64 payloads, allocating a lowered
  copy of every chunk). The rewrite lowers ASCII in place while
  appending into the pooled message buffer (`appendLowerArg`), with an
  exact `strings.ToLower` fallback for non-ASCII input. Measured: the
  client-side ToLower cost inside `AuthToken` disappeared from the CPU
  profile; output pinned byte-identical by the reference tests above.

### OPT-008 — Isolate the reverse-SOCKS5 UDP bulk-throughput decay

- **Category:** Performance/Stability. **Priority:** High.
  **Confidence:** Low (cause not yet isolated — investigation item).
- **Affected files/functions:** `cmd/gdns2tcp-client-proxy/main.go`
  (`runBidirectionalTunnel`, `agentExchange`, `tunnelTuning`),
  server-side `axchg` handler.
- **Current implementation:** measured echo throughput decays 46.64 →
  25.77 Mbps (−45 %) from 1 MiB to 100 MiB payloads over UDP DNS (C.3),
  while TCP stays flat at ~11–14 Mbps.
- **Identified limitation:** a size-dependent decay in a nominally
  size-independent pipeline suggests state that grows or degrades with
  sequence space: reorder-buffer occupancy patterns, nonce-guard behavior
  at high seq, server-side per-cid map growth, GC pressure from
  per-exchange allocations, or scheduler effects with 96 long-lived
  workers.
- **Proposed optimization (investigation plan):** (1) re-run the echo
  matrix with the server's pprof enabled and diff CPU/heap profiles at
  1 MiB vs 100 MiB; (2) add per-tunnel counters (in-flight axchgs,
  reorder occupancy, ERR-seq retries, pool rotation events) to the log
  channel; (3) test with `GOGC=off` and `GOMEMLIMIT` variants to bound GC
  influence; (4) if the decay tracks reorder-buffer occupancy, evaluate a
  larger reorderCap for bulk mode or per-worker sequence striping to keep
  the contiguous-advance path hot.
- **Evidence:** C.3 matrix; the agent's adaptive controller (3 s
  error-rate window) compensates for *errors* but cannot see
  pure-throughput decay.
- **Expected benefits:** recovering the 1 MiB rate at 100 MiB would raise
  bulk tunnel throughput ~1.8× (46.6/25.8).
- **Estimated gain:** target — the measured 45 % gap; not guaranteed
  until the cause is isolated.
- **Implementation complexity:** Medium (investigation, then a bounded
  fix). **Regression risk:** depends on the chosen fix.
- **Compatibility impact:** none if fixes stay inside tuning parameters.
- **Trade-offs:** larger reorder buffers trade memory for tolerance.
- **Validation strategy:** re-run `TestReverseSocksThroughput` A/B;
  30-minute sustained-stream soak with throughput sampling.
- **Status: FIXED (2026-10-16).** The isolation harness
  (`TestSOCKSDecayIsolation`, bench_e2e tag) showed the decay is NOT
  progressive: one step down after ~20-30 MiB, then a flat ~29 Mbps
  plateau with bounded heap and flat GC — and zero exchange errors, which
  ruled out the controller/state-growth hypotheses. The plateau profile
  pointed at two O(N)-per-response behaviors in the server's per-cid
  state: (1) `beginResponse` ran up to three full map scans per insert
  once `responseCache` hit its 512-entry cap (`maps.(*Iter).Next` 8.4 %
  of CPU + most of `beginResponse`'s 13.4 %); (2) `acceptNonce` rebuilt a
  ~65K-entry map every 512 nonces (~166K entry-copies/s + a fresh
  multi-MB map every ~0.4 s). Fixes: insertion-order FIFO eviction for
  the response cache (O(1) amortized, fresh in-flight entries re-queued,
  dead owners still released) and a 128× amortized nonce prune (retain
  up to 2×window — strictly more conservative for replay, which the
  nonceFloor range check governs anyway). **Measured: the UDP echo curve
  flattened at 93-110 Mbps — 100 MiB 25.77 → 92.96 Mbps (×3.61), 1 MiB
  46.64 → 109.62 (×2.35); TCP improved up to +100 % (32 MiB 11.45 →
  22.94). Isolation run 58 s → 17 s; GC pauses halved.** New permanent
  tests: `TestSOCKSDecayIsolation` (segmented probe + direct control) and
  the FIFO/re-queue eviction unit tests.

### OPT-009 — Cache `catalog()` directory listing (mtime-keyed)

- **Category:** Efficiency. **Priority:** Low. **Confidence:** Medium.
- **Affected files/functions:** `internal/dnsserver/server.go`
  (`catalog` handler — `ReadDir` per query).
- **Current implementation:** every `catalog` query scans the data
  directory and re-lists entries.
- **Identified limitation:** interactive `ls`-style workloads (and the
  PS1 client's List mode) issue repeated catalog queries; each pays a
  directory scan that grows with the data dir.
- **Proposed optimization:** cache the catalog response keyed by
  (dir mtime, ns) with a short TTL (1–2 s); invalidate on mutations the
  server performs itself (upload finalize, delete).
- **Evidence:** source-level analysis; interactive workloads are
  latency-sensitive and low-volume (no profile captured — labeled
  analysis-based).
- **Expected benefits:** sub-millisecond repeat catalogs; reduced
  directory I/O under bursty listing.
- **Estimated gain:** modeled; small but user-visible on interactive use.
- **Implementation complexity:** Low. **Regression risk:** Low-Medium
  (staleness window must respect out-of-band mutations; mtime granularity
  on some filesystems is 1 s — hence the TTL).
- **Compatibility impact:** none.
- **Trade-offs:** listings may be up to TTL stale after external
  directory changes.
- **Validation strategy:** dnsserver suite; an E2E test mutating the dir
  and asserting freshness after TTL.
- **Status: IMPLEMENTED (2026-10-16), as a pure TTL cache.** The mtime
  key from the original proposal was dropped deliberately: on coarse-mtime
  filesystems (this host's overlayfs) it cannot detect same-second
  mutations, which would break the staleness bound — the TTL alone
  guarantees 1 s everywhere. Server-side mutations (upload publish)
  invalidate the cache immediately, so the upload → list flow is
  instant. **The black-box e2e suite written for the tests/ relocation
  found a real pre-existing bug through this path: an empty data dir
  produced an empty-string TXT reply, which every client parses as "no
  TXT response" — fixed as "Catalog contains 0 pages." (the existing
  client regex treats it as a zero-file listing), pinned by unit and e2e
  tests.**`TestCatalogPagesCachedInvalidation` covers hit/refresh/hidden
  filtering.

### OPT-010 — Single-pass streaming decode for `-no-resume` downloads

- **Category:** Architecture. **Priority:** Medium. **Confidence:** High
  (design), gain unmeasured.
- **Affected files/functions:** `cmd/gdns2tcp-client/main.go`
  (`decodeDownloadedFile`: spool → temp `protected` → temp `compressed`
  → temp `output` → rename), `internal/codec` (streaming decoder),
  `internal/crypto` (`secure.OpenFile` stream API).
- **Current implementation:** the decode pipeline writes the payload
  through three temp files before the final rename — **4 disk passes**
  per download (batch writes to spool + 3 sequential rewrites) and ~3×
  the file size in temporary disk usage.
- **Identified limitation:** avoidable I/O and temp-space usage; on
  disk-constrained endpoints the temp footprint can exceed the free space
  the output file itself needs.
- **Proposed optimization:** for `-no-resume` transfers, compose the
  existing streaming primitives into a single pipeline: spool-reader →
  codec base64/chunk reader (streaming reader already exists) → AEAD
  stream reader → decompressor → output file, with SHA-256 verified
  incrementally. Resume mode keeps the current spool design (it needs the
  random-access spool anyway).
- **Technical rationale:** all required components exist as stream
  readers/writers today; the 4-pass form is an artifact of reusing the
  resume path unconditionally.
- **Evidence:** source-level pipeline inspection; RSS measurements show
  memory is already fine (26.7 MB) — this is purely I/O and temp-space.
- **Expected benefits:** −2 disk passes and −~2× temp disk usage per
  no-resume download; faster completion on slow disks.
- **Estimated gain:** modeled; disk-bound only — network-bound transfers
  see little change.
- **Implementation complexity:** Medium (error-path plumbing, SHA
  verification placement). **Regression risk:** Medium (decode is the
  integrity-critical path; golden-file tests mandatory).
- **Compatibility impact:** none (output files byte-identical).
- **Trade-offs:** two decode code paths to maintain (resume vs
  no-resume) unless unified behind an io.Reader composition.
- **Validation strategy:** golden-file byte-equality tests across
  gzip/zstd codecs and sizes; interrupted-download cleanup tests;
  `bench_e2e` matrix A/B on tmpfs-vs-disk.
- **Status: DEFERRED (2026-10-16), evidence-based.** Reading
  `internal/crypto.OpenFile` shows the pipeline is two-pass BY DESIGN: a
  full HMAC verification pass over the ciphertext runs BEFORE any
  plaintext is written ("preventing a corrupt spool from producing any
  output file"). A single-pass streaming decode would decrypt before the
  trailing MAC is known — weakening an intentional integrity ordering —
  or require the same second pass over a pipe (no net saving, since
  OpenFile also depends on `Stat`/`Seek` file semantics). With transfers
  network-bound and RSS already O(1) (26.7 MB at 100 MiB), the disk-pass
  saving does not justify the crypto-adjacent risk. Revisit only if a
  disk-constrained deployment demonstrates the temp-space footprint as a
  real constraint.

### OPT-011 — Adaptive upload parallelism (mirror the agent's controller)

- **Category:** Performance/Scalability. **Priority:** Medium.
  **Confidence:** Medium.
- **Affected files/functions:** `cmd/gdns2tcp-client/main.go`
  (`uploadFile` worker fan-out; default parallelism 64, cap 128 since
  Addendum 5), `cmd/gdns2tcp-client-proxy/main.go`
  (`runBidirectionalTunnel` controller — the in-repo precedent).
- **Current implementation:** upload parallelism is static for the whole
  transfer; the agent already runs an error-rate-driven
  increase/decrease controller (3 s window, min workers/8, step
  workers/8) for tunnels.
- **Identified limitation:** a fixed 64 workers is right for
  authoritative low-RTT paths and too aggressive for rate-limiting
  recursive resolvers; the recursive-path tunnel presets (12/8 workers)
  exist precisely because of measured rate-limiting, but the file-upload
  path does not adapt.
- **Proposed optimization:** reuse the agent controller pattern for
  upload workers: start at the path-appropriate preset (direct → 64,
  recursive-detected → 16), scale down on error-rate > 0.3, recover at
  < 0.05, same min/step ratios, floor of 2 workers.
- **Technical rationale:** measured in-repo precedent (tunnel controller);
  recursive resolvers rate-limit per-client burst, and halving workers on
  errors converts hard failures into sustained (if slower) progress.
- **Evidence:** agent controller design comments (`recursiveUDPTuning`);
  Addendum 5 resolver measurements.
- **Expected benefits:** fewer stalled/failed uploads through
  rate-limiting resolvers; no change on authoritative paths (the
  controller stays at max when error rate is low).
- **Estimated gain:** reliability-oriented; throughput upside only in the
  degraded regime (unquantified).
- **Implementation complexity:** Medium. **Regression risk:** Low
  (bounded controller, floor of 2).
- **Compatibility impact:** none.
- **Trade-offs:** oscillation risk handled by the same hysteresis the
  agent uses (thresholds 0.3/0.05, 3 s window).
- **Validation strategy:** unit-test the controller against synthetic
  error series; E2E through a resolver with artificial rate limiting.
- **Status: IMPLEMENTED (2026-10-16).** `uploadFile` now runs the
  agent-style controller (3 s window, scale-down at >30 % error rate,
  recovery at <5 %, floor 2) plus per-chunk retry with 250 ms stepped
  backoff (server acks duplicate chunk indexes silently, so retries are
  idempotent). Pinned by `TestUploadFileRetriesRateLimitedChunks`: a UDP
  drop-proxy silently discards every uchunk query for 900 ms — long
  enough to exhaust the resolver's own retries — and the upload must
  still complete byte-exact (PASS, 5.3 s).

### OPT-012 — Cross-tunnel worker sharing for many concurrent SOCKS tunnels

- **Category:** Scalability. **Priority:** Low. **Confidence:** Medium
  (analysis-based).
- **Affected files/functions:** `cmd/gdns2tcp-client-proxy/main.go`
  (`tuningForCfg`, per-tunnel worker pools; one tunnel per connection).
- **Current implementation:** each tunnel gets its own worker set
  (96 UDP direct), reorder buffer, and shard cursors — ~2.1 MB worst-case
  reorder memory and 96 goroutines per tunnel.
- **Identified limitation:** N concurrent tunnels multiply goroutines and
  DNS burst pressure by N; a browser-style workload (dozens of
  connections) can collectively overshoot resolver rate limits even
  though each tunnel individually respects them.
- **Proposed optimization:** a process-wide worker budget (semaphore over
  total in-flight axchgs) with per-tunnel fairness (round-robin or
  weighted by activity), keeping per-tunnel minimums for interactivity.
- **Evidence:** source-level analysis; no multi-tunnel load test executed
  in this audit (labeled analysis-based).
- **Expected benefits:** predictable behavior at high tunnel counts;
  avoids collective rate-limit triggers.
- **Estimated gain:** unknown until a multi-tunnel soak is run (part of
  the validation).
- **Implementation complexity:** Medium-High (fairness semantics).
  **Regression risk:** Medium (starvation risks if fairness is wrong).
- **Compatibility impact:** none.
- **Trade-offs:** added scheduler complexity; possible interactivity
  latency under contention if minimums are set too low.
- **Validation strategy:** new multi-tunnel E2E test (e.g., 16
  concurrent echoes + interactive probes); soak for fairness drift.

### OPT-013 — Re-measure and republish the README throughput table

- **Category:** Docs/Accuracy. **Priority:** Medium. **Confidence:** High.
- **Affected files/functions:** `README.md` performance section.
- **Current implementation:** the table advertises ~0.25 Mbps upload —
  measured current code does 16–22 Mbps at 0 ms RTT and ~0.32 Mbps of
  wire at 100 ms RTT (netem): the published number matches neither
  condition and understates the tool by up to ~2 orders of magnitude.
- **Identified limitation:** misleading documentation hides real
  performance and misinforms deployment decisions.
- **Proposed optimization:** publish the `bench_e2e` matrix numbers
  (loopback) plus the netem-RTT-bound figures with their conditions, and
  note the `-batch`/resolver caps from Addendum 5.
- **Evidence:** C.2/C.3 of this report.
- **Implementation complexity:** Low. **Regression risk:** none.
- **Validation strategy:** keep the matrix command in the README so the
  numbers stay reproducible.

### OPT-014 — PS1 client: document negotiation fallbacks

- **Category:** Docs/Compat. **Priority:** Low. **Confidence:** High.
- **Affected files/functions:** `scripts/gdns2tcp-client.ps1`, README
  PS1 section.
- **Current implementation:** the zstd transfer codec and the per-query
  TC→TCP fallback are Go-client features; the PS1 client negotiates down
  (gzip; WinDNS-managed TC behavior). The README does not spell out this
  capability gap.
- **Identified limitation:** users may expect feature parity across
  clients.
- **Proposed optimization:** one README/help paragraph listing per-client
  capability deltas.
- **Implementation complexity:** Low. **Regression risk:** none.
- **Validation strategy:** review only.

### OPT-015 — Evaluated and rejected: manual DNS response packing

- **Category:** Rejected. **Confidence:** High (for the rejection).
- **Analysis:** replacing `github.com/miekg/dns` message packing with a
  hand-rolled writer could remove ~2.15 GB of matrix allocations and part
  of the ~5.6 % pack/unpack CPU on the server. Rejected because:
  (1) miekg is battle-tested against DNS wire-format edge cases
  (compression pointers, name packing, truncation-bit semantics) — the
  project's own fuzz targets exist because wire formats are easy to get
  wrong; (2) both client and server are RTT-bound in every measured
  configuration, so CPU savings do not translate to user-visible
  throughput; (3) the maintenance cost and regression risk of a custom
  wire writer outweigh a single-digit-% CPU delta visible only under
  synthetic loopback load.

## F. Top 10 recommended improvements

1. **OPT-001** — pool the 64 KiB UDP read buffers. The single largest
   measured inefficiency in the codebase (64.1 % of client allocations);
   trivial risk; established in-repo idiom.
2. **OPT-002** — hoist the per-chunk `NewReplacer`. 11.7 % of client
   allocations for a one-line fix.
3. **OPT-008** — isolate the SOCKS bulk-throughput decay. The only
   unexplained measured anomaly (−45 %); High priority because the answer
   may unlock ~1.8× bulk tunnel throughput.
4. **OPT-003** — persistent UDP sockets. Cuts the 44.6 % syscall share
   and removes the port-exhaustion failure mode demonstrated under
   resolver pathology.
5. **OPT-013** — republish real throughput numbers. The README currently
   understates the tool by up to ~100×; zero-risk accuracy fix.
6. **OPT-004** — buffer the server upload spool. 17 % of server syscalls
   during uploads eliminated for one `bufio.Writer`.
7. **OPT-010** — single-pass decode for `-no-resume`. Halves disk passes
   and temp footprint on the default no-resume path.
8. **OPT-005** — batched `ReadAt` per batch query. Cheap capacity
   headroom for multi-session serving.
9. **OPT-011** — adaptive upload parallelism. Converts rate-limited
   recursive-path failures into sustained progress, using the proven
   agent controller.
10. **OPT-006 + OPT-007** — auth-path allocation hygiene (hmacPool +
    toLowerFast on the client). Small individually, but they clean the
    per-query allocation tail on both sides with near-zero risk.

## G. Quick wins

- **OPT-001** — buffer pool (low complexity, biggest measured win).
- **OPT-002** — one-line Replacer hoist.
- **OPT-004** — bufio around the upload spool.
- **OPT-005** — batched ReadAt.
- **OPT-006 / OPT-007** — auth-path allocation hygiene.
- **OPT-009** — catalog TTL cache.
- **OPT-013 / OPT-014** — documentation accuracy.

All of these are small, testable in isolation, and carry no protocol
impact.

## H. High-impact architectural changes

- **OPT-010 (single-pass streaming decode)** — the largest architectural
  simplification available without touching the wire protocol. It removes
  the 4-pass disk artifact by composing existing stream primitives; cost
  is a second decode path (or a unified reader composition) plus golden
  tests. Justified for disk-constrained endpoints and large files.
- **OPT-012 (cross-tunnel worker budget)** — becomes necessary if the
  agent is used as a many-connection proxy; until such a workload is
  demonstrated, it should stay a design note rather than an
  implementation.
- **Not recommended:** replacing miekg/dns (OPT-015), changing the
  chunk/QNAME layout (transport-bound everywhere; the 253-byte QNAME cap
  is a DNS protocol constant), or per-chunk PBKDF2 (does not exist — the
  spool design already derives keys once per file).

## I. Stability improvements (separate assessment)

Demonstrated by experiment (fix-class):
- **Port exhaustion under resolver pathology** (C.7) — durable mitigation
  is OPT-003; the current code already survives far longer than HEAD.
- **Resolver-initiated TCP conn churn** — already mitigated (self-healing
  `redialResend`, Addendum 5); keep the tcpdump regression check in the
  resolver CI job.

Preventive (code-analysis-supported):
- **OPT-011** — adaptive upload parallelism with hard floor: converts
  rate-limit cliffs into graceful degradation. Low complexity because the
  controller logic already exists in the agent.
- **OPT-012** — bounded collective DNS pressure across tunnels: prevents
  a whole class of "works with 5 tunnels, breaks with 50" incidents.
- **Reorder-buffer overflow accounting** — the agent logs overflow as a
  lost-seq diagnosis and closes the tunnel; a counter metric rather than
  a log line would let long-running deployments detect chronic reorder
  pressure. (Small, cheap.)

Speculative (require evidence before implementing):
- Dynamic timeout adaptation based on observed RTT distributions: the
  current fixed timeouts are conservative and correct on every measured
  path; adaptation adds oscillation risk for unclear gain. Do not
  implement without a workload demonstrating timeout misfit.
- GC tuning (`GOGC`/`GOMEMLIMIT` defaults) for the agent: re-measure
  after OPT-001-style fixes land; premature now.

## J. Performance bottleneck analysis

**What actually limits gdns2tcp, per path:**

- **Download (direct authoritative):** per-batch DNS round trip ×
  parallelism. At 0 ms RTT the measured 89–165 Mbps is the practical
  ceiling of the 254 B/chunk + batch-14 design; at 100 ms RTT it is
  RTT-bound (313 q/s upload-side equivalent). Server CPU is idle-level
  (0.41 cores at 6×12 MiB). Optimizations change constants, not the
  asymptote: the asymptote is DNS-per-chunk round trips.
- **Upload:** serialized chunk emission inside the 253-byte QNAME budget;
  measured 16–22 Mbps at 0 ms RTT, 0.32 Mbps of wire at 100 ms RTT.
  Batching is impossible (payload in QNAME); PBKDF2 is per-file already.
  The only real levers are parallelism stability (OPT-011) and CPU
  trimming (OPT-002/006/007).
- **Reverse SOCKS5 UDP bulk:** decay with size (OPT-008) — the only
  measured *anomaly*; interactive latency is already halved by the
  bidirectional axchg design.
- **Reverse SOCKS5 TCP:** flat 11–14 Mbps, capped by 32 workers over a
  finite TCP pool (per-conn HoL by design); raising the pool would trade
  FDs and fairness for throughput — measured cap documented, change not
  recommended without a demonstrated need.
- **Client CPU:** 44.6 % syscalls (OPT-003) + 64.1 % allocations from
  exchangeUDP (OPT-001) + 11.7 % Replacer (OPT-002) — i.e., ~80 % of the
  measured waste sits in three named locations.
- **Server CPU:** irreducible sendmsg/recvmsg (~82 % of syscall time);
  reducible: per-chunk spool writes (17 %, OPT-004), per-chunk preads
  (OPT-005), mallocgc pressure (OPT-006).

## K. Prioritized implementation roadmap

Phase 1 — zero-risk allocation hygiene (1 PR, hours):
OPT-001 → OPT-002 → OPT-006 → OPT-007. Validate with the matrix
`-memprofile` A/B; expected: client alloc_space −~75 %.

Phase 2 — syscall reduction (1 PR, a day):
OPT-003 (UDP socket pool with late-answer isolation) + OPT-004 (spool
bufio) + OPT-005 (batched ReadAt). Validate with `-cpuprofile` A/B
(Syscall6 share) + interrupted-session tests.

Phase 3 — investigation (timeboxed):
OPT-008 (decay isolation per the plan in E). Outcome decides whether a
tuning change, a buffer change, or a server-side fix follows.

Phase 4 — architecture & reliability:
OPT-010 (streaming decode) → OPT-011 (adaptive upload parallelism) →
OPT-009 (catalog cache). Each independent; OPT-010 needs golden tests
first.

Phase 5 — docs:
OPT-013 → OPT-014 (any time; independent).

Dependencies: OPT-010 benefits from landing after Phase 1 (profile noise
reduced); OPT-011 is independent; OPT-012 blocked on a demonstrated
multi-tunnel workload.

## L. Validation and regression strategy

- **Primary instrument:** the `bench_e2e` matrices
  (`TestThroughputMatrix`, `TestReverseSocksThroughput`) — run A/B with
  `-cpuprofile`/`-memprofile` for every Phase-1/2 change; require
  alloc_space and Syscall6 deltas in the PR description.
- **Regression gates:** full `go test ./... -count=1`; `-race` on
  `./internal/...`, `./cmd/...`; `make cover-check` (≥85 %).
- **New tests required per change:** OPT-001 — pool-escape audit +
  TC-fallback ownership test; OPT-003 — delayed-duplicate-answer
  isolation test; OPT-004 — interrupted-upload flush test; OPT-005 —
  golden batch-content test; OPT-010 — golden-file byte equality across
  codecs/sizes; OPT-011 — synthetic error-series controller test.
- **Soak:** 30-minute sustained SOCKS stream + 100 MiB transfers before
  and after Phase 2/3.
- **Resolver-path regression:** the unbound matrix job (already in CI)
  plus an occasional tcpdump check for client-TCP close attribution.

## M. Uncertainty and investigation gaps

1. **OPT-008 root cause** — unisolated; the −45 % decay is measured, the
   mechanism is hypothesized. Highest-value open question.
2. **Wall-clock gains of Phase 1/2 on loopback** — allocation and syscall
   reductions are measured facts; their translation to end-to-end latency
   is bounded but not separately A/B-measured (the transfer paths are
   RTT-bound, so gains concentrate in CPU headroom and variance).
3. **Multi-tunnel behavior (OPT-012)** — no load test was run; the
   recommendation is analysis-based by construction.
4. **catalog/interactive latency (OPT-009)** — analysis-based; no profile
   captured (interactive volume too low to sample).
5. **Windows/macOS runtime deltas** — the CI matrix covers build/test/E2E
   on real runners, but no pprof-grade profiling was performed on
   Windows-specific paths (WinDNS P/Invoke behavior was validated
   functionally under Wine and in CI, not performance-profiled).
6. **Packet-loss behavior** — netem loss injection was not run in this
   pass (loss interacts with the TC/TCP fallback in ways the current
   matrix does not exercise); a follow-up with `netem loss 1% 25%` on
   both matrix suites would close it.

## N. Live-deployment stability audit (delegated VPS zone, 2026-10-19, post-OPT fixes)

First stability soak against the live delegated deployment (RTT 3.2 ms).
Server instrumented with `-pprof-addr`; ~250K queries across the run.

### N.1 Resource stability — no leaks
Over 6 consecutive 10 MiB downloads + 2 uploads + 3 concurrent downloads
(~250K queries): gdserver goroutine profile size 2633→2805→**2631 bytes**
(returns to baseline), fds stable at 10–13, RSS 15→29.5→16.6 MB (growth
tracks the download cache contents — bounded by `-cache-max-bytes`),
agent fds flat at 21. **No goroutine/fd/memory leaks detected.**

### N.2 Failure drills — graceful
- **`kill -9` the agent mid-download**: the transfer COMPLETED anyway —
  systemd restarted the agent in ~2 s and the client's resolver retries
  absorbed the gap. Agent loss is transparent for in-flight transfers.
- **`systemctl restart gdns2tcp` mid-download**: clean failure —
  `batch 398 length 19, want 3556` (the restarted server no longer knows
  the sid; the length check catches the error string), no corruption,
  re-runs resume from the client spool (`-cache-dir`).
- **3 concurrent downloads**: 7.58 s for 3×10 MiB = **33.2 Mbps
  aggregate (2.7× single-stream scaling)**, all SHA-verified.

### N.3 New product findings (from the soak)
1. **Late `-out` existence check wastes full transfers**: the client
   transfers and decodes everything, then `publishOutputNoOverwrite`
   (`os.Link`, main.go:1246) refuses with "output file already exists".
   A 10 MiB download to an existing `-out` wastes the whole transfer.
   Fix: `os.Lstat(outputPath)` early in `downloadFile` (before `dinit`),
   keep the late link for TOCTOU safety.
2. **Warm-download timing anomaly**: identical warm downloads alternate
   0.6 s / 5.8 s with no server-side cache invalidation logged and no
   client error text difference (the server logs no cache events at all —
   feeds N1 metrics case). Unresolved; repro: run the same `-download`
   twice with the output removed vs kept (see soak script).
3. **Resume-cache leftovers after success**: with a custom `-cache-dir`
   a completed download leaves `.lock` + spool files behind (hygiene;
   the flock is released on exit so correctness is unaffected).
4. **Recursion TC-fallback tax measured**: recursion download 25.7 s vs
   5.8–6.9 s direct (~4×) — per-query TC→TCP fallback cost through
   1.1.1.1; strengthens roadmap M1 (adaptive batch).
5. Audit-methodology note: the SYN-count probe used a wrong tcpdump
   grep pattern (`SYN` vs `[S]`) — the ×4 timing delta is the reliable
   evidence.

### N.4 Measurement conditions
VPS: 4 vCPU / 5.9 GB / Debian, gdserver under systemd with pprof,
client on the office host (RTT 3.2 ms — the VPS is metro-adjacent, so
Internet-path numbers here are close to loopback; the ~50 ms-RTT column
of the old table remains the long-path reference). tcpdump installed on
the VPS for the drill.

Reproducibility: all profiles and logs referenced here were produced on
this host from the current working tree; the matrix commands are in the
`bench_e2e` file headers (`go test -tags bench_e2e -run <Test> -v -timeout
30m ./cmd/...`), profiles in `/tmp/gd4/*.prof` (ephemeral — regenerate
via the documented commands when needed).