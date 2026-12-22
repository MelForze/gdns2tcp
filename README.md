# gdns2tcp

DNS tunnel that moves files and proxies TCP traffic through TXT records.

- **File transfer** — upload / download files up to 33.55 / 268.44 MB
- **Client self-distribution** — server serves its own client binaries via DNS, no pre-installed tooling required
- **Reverse SOCKS5** — agent inside a private network polls the server; operator connects to the server's SOCKS5 port and exits from the agent

Payloads use gzip or negotiated zstd, then AES-256-CBC (PBKDF2-SHA256, 100 k iter) with HMAC-SHA256.
Every DNS query carries a per-minute HMAC token.

| Component | Platform | Notes |
|---|---|---|
| `gdns2tcp` | Linux, macOS | Authoritative DNS server |
| `gdns2tcp-client` | Linux, macOS, Windows | ~4 MB, static, no CGO |
| `gdns2tcp-client.ps1` | Windows (PS 5.1+) | Single self-contained script, no .exe needed |
| `gdns2tcp-client-proxy` | Linux, macOS, Windows | Reverse SOCKS5 agent |

---

## Throughput

### VPS benchmark (2026-10-25)

One matrix for **`-ds <VPS IP>` versus omitting `-ds`**, with and without
`-tcp`. The server is on a separate VPS; clients run on an external Linux
host and its Windows VM. All executable builds are amd64.
**1 MB = 1,000,000 bytes.** Each successful cell shows **MB/s (elapsed seconds)**,
using complete, size- and SHA-256-verified payloads. Failed or incomplete
transfers have no throughput value.

The port **53** comparison uses the deployed domain, warm server spool,
default client settings and no local download resume: files are **10 MB down /
1 MB up**, SOCKS comparison streams **0.1 MB each way**. The clearly marked **15354 reference**
rows retain the previous large-transfer checks: files **100 MB / 10 MB**, SOCKS
**10 MB / 10 MB**. Compare modes with the same payload sizes and port.

| Client / runtime | DNS flags | Requested DNS | DL / UL, MB | Download MB/s (s) | Upload MB/s (s) |
| --- | --- | --- | ---: | ---: | ---: |
| Go CLI · Linux amd64 | `-ds VPS` | UDP* | 10 / 1 | DNS timeout | DNS timeout |
| Go CLI · Linux amd64 | `-ds VPS` | TCP | 10 / 1 | SERVFAIL (58.82 s) | SERVFAIL (14.59 s) |
| Go CLI · Linux amd64 | `-ds` omitted | UDP* | 10 / 1 | DNS error (179.57 s) | DNS error (25.62 s) |
| Go CLI · Linux amd64 | `-ds` omitted | TCP | 10 / 1 | SERVFAIL (87.83 s) | 0.0315 (31.72) |
| Go CLI · Linux amd64 · reference | `-ds VPS -dp 15354` | TCP | 100 / 10 | 0.7976 (125.37) | 0.0418 (239.03) |
| Go EXE · Windows amd64 | `-ds VPS` | UDP* | 10 / 1 | Timeout (>600 s) | 0.0244 (40.95) |
| Go EXE · Windows amd64 | `-ds VPS` | TCP | 10 / 1 | 0.1672 (59.83) | 0.0255 (39.17) |
| Go EXE · Windows amd64 | `-ds` omitted | UDP* | 10 / 1 | SERVFAIL (345.05 s) | 0.0171 (58.53) |
| Go EXE · Windows amd64 | `-ds` omitted | TCP | 10 / 1 | 0.1103 (90.65) | 0.0118 (84.43) |
| Go EXE · Windows amd64 · reference | `-ds VPS -dp 15354` | TCP | 100 / 10 | 0.5356 (186.72) | 0.0330 (302.58) |
| PS1 · Windows 5.1 | `-ds VPS` | UDP* | 10 / 1 | Timeout (108.85 s) | 0.0107 (93.34) |
| PS1 · Windows 5.1 | `-ds VPS` | TCP | 10 / 1 | 0.0773 (129.31) | 0.0121 (82.59) |
| PS1 · Windows 5.1 | `-ds` omitted | UDP* | 10 / 1 | 0.0288 (347.36) | 0.0115 (87.27) |
| PS1 · Windows 5.1 | `-ds` omitted | TCP | 10 / 1 | 0.0730 (137.01) | 0.0069 (145.02) |
| PS1 · Windows 5.1 · reference | `-ds VPS -dp 15354` | TCP | 100 / 10 | 0.1871 (534.59) | 0.0164 (609.36) |
| SOCKS · Linux amd64 | `-ds VPS` | UDP* | 0.1 / 0.1 | DNS timeout | DNS timeout |
| SOCKS · Linux amd64 | `-ds VPS` | TCP | 0.1 / 0.1 | 0.0037 (26.75) | 0.0158 (6.35) |
| SOCKS · Linux amd64 | `-ds` omitted | UDP* | 0.1 / 0.1 | 0.0054 (18.47) | 0.0207 (4.83) |
| SOCKS · Linux amd64 | `-ds` omitted | TCP | 0.1 / 0.1 | 0.0034 (29.71) | Timeout (62.41 s) |
| SOCKS · Linux amd64 · reference | `-ds VPS -dp 15354` | TCP | 10 / 10 | 0.0169 (592.99) | 0.2695 (37.11) |
| SOCKS · Windows amd64 | `-ds VPS` | UDP* | 0.1 / 0.1 | 0.0045 (22.03) | Timeout (29.51 s) |
| SOCKS · Windows amd64 | `-ds VPS` | TCP | 0.1 / 0.1 | 0.0036 (27.60) | 0.0147 (6.80) |
| SOCKS · Windows amd64 | `-ds` omitted | UDP* | 0.1 / 0.1 | 0.0052 (19.39) | TC=1 (6.37 s) |
| SOCKS · Windows amd64 | `-ds` omitted | TCP | 0.1 / 0.1 | 0.0040 (25.26) | 0.0205 (4.87) |
| SOCKS · Windows amd64 · reference | `-ds VPS -dp 15354` | TCP | 10 / 10 | 0.0118 (850.60) | 0.1752 (57.06) |

* `-ds VPS` always means the VPS address. Without it, file clients use the
  OS DNS configuration; SOCKS agents try delegation discovery first and then
  fall back to the OS resolver. The port 53 rows use the default DNS port.
* **UDP\*** means `-tcp` was omitted. Go file clients and system DNS APIs can retry a
  truncated response over TCP. A logged whole-agent promotion is shown as
  **UDP → TCP**. The agent has no per-query data fallback; neither does
  PS1 with explicit `-ds`.
* On the Linux host, external TCP/53 responses carried `RA`, while the VPS
  itself returned `AA`; failures on that route include intermediate DNS
  `SERVFAIL`. A successful small probe is not a successful file transfer.
* Windows uses QEMU **TCG**, 6 virtual CPUs / 6442 MB RAM, Windows 10 build
  19044 and PowerShell 5.1. Results include software CPU emulation. Its DNS
  comparison uses the adapter's DHCP DNS configuration.
* Go's native DNS upload now uses hostname-safe **base32 + gzip**, fixing
  local rejection of `+zstd` and base64 labels. The affected native upload
  cells are repeated with the fix; other code paths retain their measurements.
* A separate Windows UDP check with **batch 1** completed **1 MB in 28.62 s**
  with SHA-256 verified. It does not replace the default batch-14 timeout rows.

Methodology, errors and build identities: [DNS path matrix report](audit-artifacts/VPS_DNS_MATRIX_2026-10-25.md).
Previous large-file measurements: [100 MB client report](audit-artifacts/VPS_CLIENT_BENCHMARK_2026-10-25.md).

### Client capability matrix

| Feature | `gdns2tcp-client` (Go) | `gdns2tcp-client.ps1` |
| --- | --- | --- |
| Transfer compression | gzip with native DNS; gzip/zstd with raw DNS | gzip |
| Per-query TC→TCP fallback | yes | system WinDNS path only; explicit `-DnsServer` has none |
| Chunk-level retry + adaptive upload/download parallelism | yes | static |
| Binary client bootstrap over DNS | yes (served by `-clients-dir`) | yes |

Go downloads treat `-parallelism` as a ceiling: they start with up to eight
concurrent DNS attempts, reduce concurrency on high error rates or inflated RTT,
and double the limit on clean startup windows. After the first congestion event,
growth pauses for five seconds and then resumes in smaller steps.
Retry pauses include jitter; attempts release their concurrency
slot before waiting. The existing budget remains up to three batch rounds,
each with `-retries` DNS attempts. PS1 retains static concurrency.

The matrix above predates adaptive download concurrency and remains a baseline.
New VPS comparisons, including 100 MB downloads and a controlled overloaded DNS
path: [adaptive download report](audit-artifacts/ADAPTIVE_DOWNLOAD_2026-10-25.md).

---

## Quick start

### 1. Build

```sh
make clients servers     # cross-compile all binaries → ./clients + ./servers
make build               # current platform only → ./servers/gdns2tcp, ./gdns2tcp-client, ./gdns2tcp-client-proxy
```
### 2. Run the server

```sh
sudo ./servers/gdns2tcp -domain files.example.com -p "change-me"
```

Listens on UDP+TCP :53 and serves client binaries from `./clients`.

### 3. Delegate the DNS zone

Add NS + A records in the **parent** zone so that recursive resolvers
forward queries for `files.example.com` to your server:

| Type | Name | Value |
|---|---|---|
| `NS` | `files.example.com.` | `ns1.example.com.` |
| `A`  | `ns1.example.com.` | `<server-ip>` |

After starting the server (step 3), verify that delegation works:

```sh
dig +short TXT EnCoDiNg.test.files.example.com    # → "base64"
```

If you see `"base64"` — the recursive resolver successfully reached
gdns2tcp through the delegation. gdns2tcp only answers TXT queries;
`dig NS` against it will return an empty response — that is expected.

For local/private testing without delegation, pass `-ds <server-ip>` to
every client instead.

### 4. Fetch a client over DNS

The server returns a bootstrap shell script as a DNS TXT record — no
pre-installed client needed:

```sh
# Go file client — auto-detects OS/arch
dig +short +tcp TXT boot.files.example.com | tr -d '" ' | base64 -d | sh

# Go proxy agent
dig +short +tcp TXT boot-proxy.files.example.com | tr -d '" ' | base64 -d | sh

# PowerShell client
dig +short +tcp TXT boot-ps1.files.example.com | tr -d '" ' | base64 -d | sh
```

**Windows PowerShell** (no `dig` needed — uses `Resolve-DnsName` or
`nslookup`):

```powershell
# Go file client (.exe) — auto-detects arch
$t=(Resolve-DnsName pboot.files.example.com -Type TXT -TcpOnly).Strings -join ""
iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t)))

# PowerShell client (.ps1)
$t=(Resolve-DnsName pboot-ps1.files.example.com -Type TXT -TcpOnly).Strings -join ""
iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t)))

# Proxy agent (.exe)
$t=(Resolve-DnsName pboot-proxy.files.example.com -Type TXT -TcpOnly).Strings -join ""
iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t)))
```

### 5. Transfer files

```sh
# Linux / macOS
./gdns2tcp-client -d files.example.com -p "change-me" --list
./gdns2tcp-client -d files.example.com -p "change-me" --upload ./sample.txt
./gdns2tcp-client -d files.example.com -p "change-me" --download sample.txt -out ./sample.copy.txt
```

```powershell
# Windows — Go client (.exe) or PowerShell (.ps1)
.\gdns2tcp-client-windows-amd64.exe -d files.example.com -p "change-me" --list
.\gdns2tcp-client.ps1 -Domain files.example.com -Pass "change-me" -Mode List
.\gdns2tcp-client.ps1 -Domain files.example.com -Pass "change-me" -Mode Upload -InFile .\sample.txt
.\gdns2tcp-client.ps1 -Domain files.example.com -Pass "change-me" -Mode Download -Filename sample.txt -OutFile .\sample.copy.txt
```

Add `-tcp` (Go) or `-Tcp` (PowerShell) if UDP is blocked.

---

## Reverse SOCKS5

```
operator ── TCP/SOCKS5 ──> server:9050 ── DNS tunnel ──> agent ──> upstream
```

The agent polls the server from inside a private network. The operator
connects to the server's SOCKS5 port; traffic exits from the agent.
Tunnel encryption: AES-256-GCM keyed by `(secret, cid)`.

### Setup

```sh
# Server — enable proxy and expose SOCKS5
sudo ./servers/gdns2tcp -domain files.example.com -p "change-me" \
  -allow-proxy -socks-listen 0.0.0.0:9050 -socks-no-auth
```

```sh
# Agent (Linux / macOS) — fetch and run
dig +short +tcp TXT boot-proxy.files.example.com | tr -d '" ' | base64 -d | sh
./gdns2tcp-client-proxy -d files.example.com -p "change-me"
```

```powershell
# Agent (Windows) — fetch and run
$t=(Resolve-DnsName pboot-proxy.files.example.com -Type TXT -TcpOnly).Strings -join ""
iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t)))
.\gdns2tcp-client-proxy-windows-amd64.exe -d files.example.com -p "change-me"
```

SOCKS5 binds `127.0.0.1:9050` by default after the first agent connects.
Add `-socks-no-auth=false` to enable RFC 1929 auth (user `gdns2tcp`,
password = `-p` value).

---

## Advanced

### Deploy to a remote host

```sh
make clients servers
HOST=root@<server-ip>
ssh $HOST 'mkdir -p ~/gdns2tcp/clients ~/gdns2tcp/data'
scp servers/gdns2tcp-server-linux-amd64 $HOST:~/gdns2tcp/gdns2tcp
scp clients/* $HOST:~/gdns2tcp/clients/
ssh $HOST '~/gdns2tcp/gdns2tcp \
  -domain files.example.com \
  -p "change-me" \
  -listen 0.0.0.0 \
  -data-dir ~/gdns2tcp/data \
  -clients-dir ~/gdns2tcp/clients'
```

For ARM64 hosts, replace `linux-amd64` with `linux-arm64`. Add
`-allow-proxy -socks-listen 0.0.0.0:9050 -socks-no-auth` to enable
the reverse SOCKS5 tunnel.

Client artifacts (`-clients-dir`) are served with hot reload: files can be
added to or replaced in the directory while the server is running — the next
manifest request re-hashes and serves the new bytes, no restart required.
A missing artifact file in `-clients-dir` only logs a warning at startup;
the server starts regardless and serves the artifact once the file appears.

### Multi-domain sharding

Public resolvers rate-limit per authoritative zone. Delegating several
zones to the same server lets clients round-robin QNAME suffixes:

| Type | Name | Value |
|---|---|---|
| `NS` | `files.example.com.`  | `ns1.example.com.` |
| `NS` | `files1.example.com.` | `ns1.example.com.` |
| `NS` | `files2.example.com.` | `ns1.example.com.` |
| `A`  | `ns1.example.com.`    | `<server-ip>` |

```sh
sudo ./gdns2tcp -domain files.example.com,files1.example.com,files2.example.com -p "change-me"
```

The first domain is canonical (HMAC signatures are computed under it).
The Go client accepts the same CSV form in its `-domain` flag; the PowerShell client currently supports a single domain only.

### Transfer limits

| Parameter | Default | Flag |
|---|---|---|
| Max upload size | 33.55 MB | `-max-upload-bytes` |
| Max download source | 268.44 MB | `-max-download-bytes` |
| Server cache | 1073.74 MB, 24 h TTL | `-cache-max-bytes`, `-cache-ttl` |

Downloads are compressed and encrypted as streaming disk spools — neither
side holds the full transfer in RAM. The Go client resumes incomplete
downloads automatically (`-no-resume` to disable).
