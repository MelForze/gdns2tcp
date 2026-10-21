# gdns2tcp — Future Roadmap

Companion to `GDNS2TCP_OPTIMIZATION_REPORT.md`. Ideas are grouped by
horizon and gated on evidence: nothing here should be implemented without
the trigger condition listed. Measured facts are labeled as such;
everything else is a hypothesis until benchmarked.

## Horizon 0 — immediately after the first commit/push

### R1. Validate the CI matrix on real runners
The 4-job workflow (linux, macos, windows, linux-resolver) has only been
validated by local simulation (actionlint + Wine + step replays). The
first real push is the gate: expect Windows-specific flakiness in the
SOCKS echo timing and possibly in `t.TempDir`/path handling. Budget one
fix cycle.

### R2. Re-baseline the VPS throughput table
The README VPS table predates the optimization pass. Re-run the same
10 MiB matrix on the real VPS to quantify what the optimizations bought
over the Internet path (loopback already measured: download 89–125 Mbps,
SOCKS echo 93–110 Mbps, upload 16–22 Mbps QNAME-bound).

### R2b. DONE (2026-10-19): live VPS validation on the delegated zone
Full matrix against the real delegated deployment (RTT 3.2 ms, 10 MiB,
SHA-verified): download UDP direct 12.2 Mbps, recursion UDP **4.39 Mbps
(×10.4 vs the old build)**, upload TCP direct **11.2 Mbps (×21.5)**,
upload UDP direct **1.79 Mbps (×7.2)**; SOCKS echo 1.01 Mbps bidir.
Deployment: systemd units (`gdns2tcp`, `gdns2tcp-agent`, `gd-echo`) under
`/opt/gdns2tcp`; gdserver binds the VPS IP on :53 (a wildcard bind collides
with systemd-resolved's 127.0.0.53/54). Findings folded back:
- The agent's UDP transport lacks the per-query TC→TCP fallback — on
  this deployment axchg replies truncated (TC=1) and the tunnel closed;
  `-tcp` mode is the working configuration (roadmap M4 covers the code
  fix). Until fixed, deploy agents with `-tcp` through truncating
  resolvers.
- Recursion upload through 1.1.1.1 is rate-limited by the resolver
  (0.36–0.40 Mbps) — the adaptive controller degrades gracefully and
  completes where the old build stalled.

### R3. GOMEMLIMIT/GOGC re-measure for the agent
Deferred in the audit (Section I) pending the allocation fixes. Those
landed (Phase 1: −81 % alloc_space). Re-run the SOCKS matrix with
explicit GOMEMLIMIT variants; only adopt runtime tuning defaults if the
plateau profile shows GC headroom issues.

## Horizon 1 — near term, evidence exists

### N1. Metrics endpoint on the server
Long-running deployments are blind today: reorder-buffer overflows,
nonce-guard events, cache hit rates, per-cid state sizes and q/s are
only visible as log lines. A `-metrics-addr` endpoint (Prometheus text
format, stdlib only) exposing counters that already exist in code is a
small, high-value addition. Trigger: first long-running production
deployment.

### N2. Scheduled soak + fuzz CI jobs
- A nightly (cron) workflow running the 30-minute SOCKS soak and the
  100 MiB transfers — catches slow leaks/regressions the per-push suite
  cannot afford.
- Continuous fuzzing of the wire parsers (`dnshelpers`, `codec`,
  `protocol` fuzz targets already exist) — Go native fuzzing for 5–10
  minutes per job.

## Horizon 2 — mid term, gated on workload evidence

### M1. Adaptive download batch sizing
`-batch` is static. The client observes TC rates and per-query latencies;
the EWMA machinery exists in `collectAxchgRead`. Proposal: start at the
path-appropriate batch (direct → 14, recursive → 4 per the README
footnote) and adjust within [2, 32] based on the TC→TCP fallback rate and
batch-latency EWMA. Guardrails: at most one step per 5 s window; no
mid-transfer changes without re-negotiation. Trigger: users manually
tuning `-batch`.

### M2. Cross-tunnel worker budget (OPT-012)
Unchanged from the audit: a process-wide semaphore over in-flight axchgs
with per-tunnel fairness. Blocked on a demonstrated many-tunnel workload
(browser-style, 20+ concurrent connections). The 3.6× tunnel throughput
gain (OPT-008) moved the plateau — re-measure per-tunnel footprints
before designing.

### M3. Packet-loss and reorder CI campaign
netem loss (1 %/5 %/25 %) + delay jitter against both `bench_e2e`
matrices. Loss interacts with the TC→TCP fallback and the UDP pool's
discard-on-timeout in ways the current matrix does not exercise. Needs a
privileged runner (netem requires CAP_NET_ADMIN); mark the job
`continue-on-error` initially.

### M1b. Early `-out` existence check + cache-dir hygiene (from the live soak, 2026-10-19)
The live-deployment soak (report section N) found: (1) the client
transfers the FULL file and only then refuses an existing `-out`
(`publishOutputNoOverwrite` via `os.Link`) — an early `os.Lstat` before
`dinit` saves the wasted transfer (keep the late link for TOCTOU safety);
(2) a completed download with a custom `-cache-dir` leaves `.lock` +
spool files behind; (3) warm downloads alternate 0.6 s / 5.8 s with no
server-side cache events logged — needs code-level investigation and the
server-side cache metrics from N1. All three are small, bounded fixes.

### M4. PS1 client feature parity
Two Go-only capabilities: zstd transfer-codec negotiation and per-query
TC→TCP fallback. zstd in PowerShell means shelling out or shipping a
native module — likely not worth it; the TC fallback (a TCP resolve on
TC=1) is portable and moderate effort. Trigger: Windows users on
restrictive resolvers.

## Horizon 3 — experimental, prototype before believing

### E1. `net.ReadBatch` (recvmmsg) on the UDP pool
The client's remaining syscall share is one recv per query. `ReadBatch`
amortizes syscalls only when the kernel queues multiple datagrams per
socket between reads — rare under the current one-socket-per-in-flight-
query design. It would require a multiplexed socket design (like the
agent's 4-socket pool). Prototype only if post-OPT-003 profiling still
shows syscall dominance.

### E2. Zero-copy TXT assembly
`parseTXTResponse` copies every character-string into a strings.Builder
and returns a string. An `io.Reader`-returning parser would let the codec
consume payloads without the intermediate string. Bounded by the
measured Builder traffic (3.6 GB per matrix) — real but small; do it
only as part of a broader streaming pass.

### E3. Multi-file transfer manifests
The protocol is single-file per sid. A manifest command (N files under
one sid, sequential server-side publish) would cut per-file handshake
RTTs for directory transfers. Moderate protocol work; needs a real use
case first.

## Explicitly not planned

- Manual DNS wire-format replacement of miekg/dns (OPT-015: rejected —
  the system is RTT-bound everywhere and wire-format edge cases are the
  risk).
- Larger-than-QNAME upload payloads (the 253-byte DNS limit is a
  protocol constant; upload payload batching is physically impossible).
- Per-chunk KDF (does not exist — the spool design derives keys once per
  file).
- Security hardening campaigns (explicitly out of scope for the
  optimization track).

