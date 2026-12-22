// Package e2e contains black-box end-to-end tests that exercise the real
// gdns2tcp binaries — server, client and agent — exactly as a user runs
// them: processes, sockets, DNS wire traffic and all. See tests/README.md
// for why these live outside the package directories.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var binDir string

// TestMain builds the three binaries once for the whole suite.
func TestMain(m *testing.M) {
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	var err error
	binDir, err = os.MkdirTemp("", "gdns2tcp-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: temp bin dir: %v\n", err)
		os.Exit(1)
	}
	for _, pkg := range []string{"gdns2tcp", "gdns2tcp-client", "gdns2tcp-client-proxy"} {
		out := filepath.Join(binDir, pkg)
		if runtime.GOOS == "windows" {
			out += ".exe"
		}
		args := []string{"build", "-o", out}
		if raceBinaries {
			args = append(args, "-race")
		}
		cmd := exec.Command("go", append(args, "./cmd/"+pkg)...)
		cmd.Dir = repoRoot
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: build %s: %v\n", pkg, err)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(binDir)
	os.Exit(code)
}

func bin(t *testing.T, name string) string {
	t.Helper()
	out := filepath.Join(binDir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	return out
}

// run runs a binary with a hard timeout and returns (stdout+stderr, err).
func run(t *testing.T, timeout time.Duration, path string, args ...string) (string, error) {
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

// freeUDPPort reserves an ephemeral UDP port and releases it for the
// server under test.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

// freeTCPPort is the TCP counterpart for the SOCKS listener.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

type e2eServer struct {
	cmd      *exec.Cmd
	dnsPort  int
	socksAdr string
	dataDir  string
}

func startServer(t *testing.T, domain, secret string, allowProxy bool) *e2eServer {
	t.Helper()
	dataDir := t.TempDir()
	// The reserve-then-release port dance (freeUDPPort/freeTCPPort) is racy
	// when several test packages run in parallel: the kernel can hand the
	// just-released ephemeral port to another test's listener before our
	// child binds it, and the server exits immediately with
	// "bind: address already in use". Detect that class of INSTANT exit and
	// retry with fresh ports (bounded) instead of failing the test on an
	// environmental flake; a server that stays up briefly is the caller's
	// to drive through waitReady as before.
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		dnsPort := freeUDPPort(t)
		cmd := exec.Command(bin(t, "gdns2tcp"),
			"-d", domain, "-p", secret,
			"-l", "127.0.0.1", "-port", fmt.Sprint(dnsPort),
			"-data-dir", dataDir,
		)
		socks := ""
		if allowProxy {
			socks = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
			cmd.Args = append(cmd.Args, "-allow-proxy", "-socks-listen", socks)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start server: %v", err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		select {
		case err := <-exited:
			// Instant death — almost surely our port got stolen. Reap is
			// done (Wait returned); loop for fresh ports.
			lastErr = err
			continue
		case <-time.After(1500 * time.Millisecond):
			// Still alive after the bind window: a port collision would
			// have exited long before. Keep it.
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-exited // reap
		})
		return &e2eServer{cmd: cmd, dnsPort: dnsPort, socksAdr: socks, dataDir: dataDir}
	}
	t.Fatalf("server failed to bind after 8 attempts (port collisions?): last exit %v", lastErr)
	return nil
}

// waitReady polls the server with a client -list until it answers.
func (s *e2eServer) waitReady(t *testing.T, secret string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, err := run(t, 15*time.Second, bin(t, "gdns2tcp-client"),
			"-d", "files.example.com", "-p", secret,
			"-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort),
			"-retries", "5", "-list")
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never became ready: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func clientBaseArgs(s *e2eServer, secret string) []string {
	return []string{
		"-d", "files.example.com", "-p", secret,
		"-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort),
		"-retries", "5",
	}
}

// TestTransferRoundtrip runs the full user flow against the real
// binaries: upload → list → download → byte-exact comparison.
func TestTransferRoundtrip(t *testing.T) {
	const secret = "e2e-roundtrip-secret"
	s := startServer(t, "files.example.com", secret, false)
	s.waitReady(t, secret)

	input := make([]byte, 64<<10)
	if _, err := rand.Read(input); err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(t.TempDir(), "e2e-payload.bin")
	if err := os.WriteFile(inputPath, input, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, 90*time.Second, bin(t, "gdns2tcp-client"),
		append(clientBaseArgs(s, secret), "-upload", inputPath)...)
	if err != nil {
		t.Fatalf("upload failed: %v\n%s", err, out)
	}

	out, err = run(t, 60*time.Second, bin(t, "gdns2tcp-client"),
		append(clientBaseArgs(s, secret), "-list")...)
	if err != nil || !strings.Contains(out, "e2e-payload.bin") {
		t.Fatalf("list should contain the uploaded file (err=%v):\n%s", err, out)
	}

	outputPath := filepath.Join(t.TempDir(), "downloaded.bin")
	out, err = run(t, 90*time.Second, bin(t, "gdns2tcp-client"),
		append(clientBaseArgs(s, secret), "-no-resume", "-download", "e2e-payload.bin", "-out", outputPath)...)
	if err != nil {
		t.Fatalf("download failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	sumIn := sha256.Sum256(input)
	sumOut := sha256.Sum256(got)
	if !bytes.Equal(sumIn[:], sumOut[:]) {
		t.Fatalf("SHA mismatch: up=%s down=%s",
			hex.EncodeToString(sumIn[:8]), hex.EncodeToString(sumOut[:8]))
	}
}

// TestAuthFailureRejectsWrongPassword pins the authentication contract at
// the binary level: a wrong password must fail every command.
func TestAuthFailureRejectsWrongPassword(t *testing.T) {
	s := startServer(t, "files.example.com", "correct-secret", false)
	s.waitReady(t, "correct-secret")

	out, err := run(t, 60*time.Second, bin(t, "gdns2tcp-client"),
		append(clientBaseArgs(s, "wrong-secret"), "-list")...)
	if err == nil {
		t.Fatalf("wrong password must fail, output:\n%s", out)
	}
	if !strings.Contains(out, "Authentication failed") {
		t.Fatalf("expected an authentication failure message, output:\n%s", out)
	}
}

// TestReverseSocksEcho exercises the reverse SOCKS5 tunnel end to end:
// server (with -allow-proxy) + real agent binary + a minimal SOCKS5
// client, echoing a byte pattern through the DNS tunnel.
func TestReverseSocksEcho(t *testing.T) {
	const secret = "e2e-socks-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)

	// Local echo target the operator connects to through the tunnel.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}(conn)
		}
	}()

	agent := exec.Command(bin(t, "gdns2tcp-client-proxy"),
		"-d", "files.example.com", "-p", secret,
		"-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort),
		"-poll-min", "20ms", "-poll-max", "100ms",
		"-max-conn", "4", "-retries", "5")
	agent.Stderr = os.Stderr
	if err := agent.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	})

	var op net.Conn
	deadline := time.Now().Add(30 * time.Second)
	for {
		op, err = socks5ConnectE2E(s.socksAdr, secret, echo.Addr().String())
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SOCKS connect never succeeded: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	defer op.Close()

	payload := make([]byte, 256<<10)
	for i := range payload {
		payload[i] = byte(i*13 ^ (i >> 7))
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := op.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	_ = op.SetReadDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.ReadFull(op, got); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("echo write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		for i := range payload {
			if got[i] != payload[i] {
				t.Fatalf("first divergence at byte %d", i)
			}
		}
	}
}

// socks5ConnectE2E is the binary-level SOCKS5 client: RFC 1928 greeting
// with username/password auth (username "gdns2tcp", password = shared
// secret), then CONNECT to the target.
func socks5ConnectE2E(socksAddr, secret, target string) (net.Conn, error) {
	op, err := net.Dial("tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	// Offer both username/password (0x02) and no-auth (0x00). NMETHODS
	// must match the number of methods that follow.
	if _, err := op.Write([]byte{0x05, 0x02, 0x02, 0x00}); err != nil {
		op.Close()
		return nil, err
	}
	mr := make([]byte, 2)
	if _, err := io.ReadFull(op, mr); err != nil {
		op.Close()
		return nil, err
	}
	if mr[1] == 0x02 {
		// Username/password subnegotiation (username "gdns2tcp",
		// password = shared secret).
		auth := []byte{0x01, byte(len("gdns2tcp"))}
		auth = append(auth, []byte("gdns2tcp")...)
		auth = append(auth, byte(len(secret)))
		auth = append(auth, []byte(secret)...)
		if _, err := op.Write(auth); err != nil {
			op.Close()
			return nil, err
		}
		status := make([]byte, 2)
		if _, err := io.ReadFull(op, status); err != nil {
			op.Close()
			return nil, err
		}
		if status[1] != 0x00 {
			op.Close()
			return nil, fmt.Errorf("socks auth failed: %v", status)
		}
	} else if mr[1] != 0x00 {
		op.Close()
		return nil, fmt.Errorf("socks: unsupported auth method %#x", mr[1])
	}
	upHost, upPortStr, err := net.SplitHostPort(target)
	if err != nil {
		op.Close()
		return nil, err
	}
	upPort := 0
	fmt.Sscanf(upPortStr, "%d", &upPort)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(upHost).To4()...)
	req = append(req, byte(upPort>>8), byte(upPort))
	if _, err := op.Write(req); err != nil {
		op.Close()
		return nil, err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(op, rep); err != nil {
		op.Close()
		return nil, err
	}
	if rep[1] != 0x00 {
		op.Close()
		return nil, fmt.Errorf("socks connect failed: %v", rep)
	}
	return op, nil
}
