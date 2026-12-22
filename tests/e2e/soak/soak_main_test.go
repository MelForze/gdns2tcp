// Package soak contains LOCAL soak and chaos tests for the gdns2tcp
// stack (server + agent + operator SOCKS). Everything runs from the real
// binaries on loopback — no remote infrastructure. See tests/e2e for the
// baseline end-to-end suite; this package adds time-bounded operational
// stability (RSS/goroutine/thread sampling, transfer integrity) and
// deterministic self-recovery chaos cases.
//
// File ownership (task E5): only soak_*_test.go / chaos_*_test.go files
// may live in this directory.
package soak

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

const (
	soakDomain = "files.example.com"

	// soakForwarderEnv marks the re-exec'd DNS forwarder helper process
	// (spawning via -test.run selects its dedicated test).
	soakForwarderEnv   = "GDNS2TCP_SOAK_FWD_HELPER"
	soakForwarderList  = "GDNS2TCP_SOAK_FWD_LISTEN"
	soakForwarderUpstr = "GDNS2TCP_SOAK_FWD_UPSTREAM"

	// soakMinutesEnv scales the soak window for explicit long runs.
	soakMinutesEnv = "GDNS2TCP_SOAK_MINUTES"

	defaultSoakWindow   = 2 * time.Minute
	soakSampleInterval  = 10 * time.Second
	soakTransferReadTO  = 120 * time.Second
	soakSocksDialBudget = 30 * time.Second

	// Chaos workload shape: a SLOW-mode GET streams at 64 KiB/s, so
	// chaosStreamBytes takes ~32s end to end. Chaos fires once
	// chaosTriggerBytes have arrived (~4s in) — mid-transfer both before
	// and after the chaos window on every host.
	chaosStreamBytes  = 2 << 20
	chaosTriggerBytes = 256 << 10
)

// soakBinDir holds the binaries built once per package run.
var soakBinDir string

// TestMain builds the three binaries once for the whole package. The
// forwarder helper re-exec skips the build (binaries are irrelevant there).
func TestMain(m *testing.M) {
	if os.Getenv(soakForwarderEnv) == "1" {
		os.Exit(m.Run())
	}
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Dir(thisFile)
	for {
		if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(repoRoot)
		if parent == repoRoot {
			fmt.Fprintf(os.Stderr, "soak: repo root (go.mod) not found above %s\n", thisFile)
			os.Exit(1)
		}
		repoRoot = parent
	}
	var err error
	soakBinDir, err = os.MkdirTemp("", "gdns2tcp-soak-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "soak: temp bin dir: %v\n", err)
		os.Exit(1)
	}
	for _, pkg := range []string{"gdns2tcp", "gdns2tcp-client", "gdns2tcp-client-proxy"} {
		out := filepath.Join(soakBinDir, pkg)
		if runtime.GOOS == "windows" {
			out += ".exe"
		}
		args := []string{"build", "-o", out}
		if soakRaceBinaries {
			args = append(args, "-race")
		}
		cmd := exec.Command("go", append(args, "./cmd/"+pkg)...)
		cmd.Dir = repoRoot
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "soak: build %s: %v\n", pkg, err)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(soakBinDir)
	os.Exit(code)
}

// soakBin resolves a built binary name to its path.
func soakBin(t *testing.T, name string) string {
	t.Helper()
	out := filepath.Join(soakBinDir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	return out
}

// soakRun runs a binary with a hard timeout and returns (stdout+stderr, err).
func soakRun(t *testing.T, timeout time.Duration, path string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// soakFreeUDPPort reserves an ephemeral UDP port and releases it for the
// process under test.
func soakFreeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

// soakReserveDNSPort holds the same port on TCP and UDP until release is
// called. Keep both reservations while selecting the other server ports.
func soakReserveDNSPort(t *testing.T) (int, func()) {
	t.Helper()
	var lastErr error
	for range 20 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp", tcp.Addr().String())
		if err != nil {
			lastErr = err
			_ = tcp.Close()
			continue
		}
		release := func() {
			_ = udp.Close()
			_ = tcp.Close()
		}
		t.Cleanup(release)
		return tcp.Addr().(*net.TCPAddr).Port, release
	}
	t.Fatalf("reserve a shared TCP/UDP DNS port: %v", lastErr)
	return 0, func() {}
}

// soakFreeTCPPort is the TCP counterpart.
func soakFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// soakDeadline returns a per-case budget, scaled by
// GDNS2TCP_SOAK_CASE_BUDGET (seconds) when set. Defaults are chosen so
// every case is bounded well under two minutes.
func soakDeadline(t *testing.T, def time.Duration) time.Time {
	t.Helper()
	if v := os.Getenv("GDNS2TCP_SOAK_CASE_BUDGET"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			def = time.Duration(f * float64(time.Second))
		}
	}
	return time.Now().Add(def)
}
