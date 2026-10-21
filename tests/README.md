# tests/

Consolidated test suites. Two kinds live here:

## 1. Black-box, binary-level — `e2e/`

Exercises the **real executables** (`gdserver`, `gdclient`, `gdagent`)
exactly as a user runs them — processes, sockets, DNS wire traffic — with
no access to internals. `TestMain` builds all three binaries from the
repository root; every test drives them over loopback UDP/TCP: transfer
roundtrip (upload → list → download → SHA), catalog listing, wrong-
password rejection, and a reverse-SOCKS5 echo through the real agent.
Runs as part of plain `go test ./...` (no build tag), so CI gets a
binary-level regression gate on every push.

## 2. Export-only unit suites — `proxy/`, `protocol/`, `dnshelpers/`, `clihelp/`

In-package unit tests whose coverage happens to be fully expressible
through the package's **exported API** were relocated here as external
test packages (`package <pkg>_test` importing `gdns2tcp/internal/<pkg>`).
Fuzz corpora and benchmarks moved with them.

## Why the remaining white-box tests stay in the package directories

Go's testing model requires `_test.go` files that reference unexported
identifiers to live in the same directory as the package they test. A
repository-wide scan shows exactly which suites are pinned there by the
language (unexported symbols referenced per package):

| Package | Test files | Unexported refs |
|---|---|---|
| internal/dnsserver | 6 | server_test.go alone: 92 (acceptNonce, reverseConn, handleTXT, …) |
| cmd/gdns2tcp-client | 6 | 6–40 each (parseTXTResponse, uploadFile, resumeCache, …) |
| cmd/gdns2tcp-client-proxy | 9 | 2–30 each (agentExchange, agentPoll, config, …) |
| internal/codec | 2 | base64DNSReader, limitWriter, lowerWriter, … |
| internal/crypto | 2 | pkcs7Pad, pkcs7Unpad, writeAll |
| internal/protocol | 1 | hasUpper, base32LowerNoPadding |
| internal/dnshelpers | 1 | stdB32NoPad |
| cmd/gdns2tcp | 1 | main, run, newDNSServers |

Exporting these internals just to relocate the files would weaken the
public API and convert compile-time-pinned wire-format tests into
reflection-free shells. The split is therefore:

| Suite | Location | Access |
|---|---|---|
| Black-box E2E (binaries) | `tests/e2e/` | executables only |
| Export-only unit suites | `tests/<pkg>/` | exported API |
| White-box unit / fuzz / benchmarks | `internal/*/`, `cmd/*/` | in-package (Go constraint) |

Coverage note: `make cover-check` measures with `-coverpkg=./...`, so the
relocated suites keep counting toward every package's coverage.

Run everything:

```
go test ./...            # includes tests/e2e and all relocated suites
```
