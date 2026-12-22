package soak

import (
	"fmt"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// soakServer wraps the gdns2tcp server binary. It supports SIGKILL +
// restart on the same ports (chaos case c) and captures its logs.
type soakServer struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	logs     *logSpy
	domain   string
	secret   string
	dnsPort  int
	socksAdr string
	pprofAdr string
	dataDir  string
	extra    []string
}

// soakStartServer launches the server binary; when allowProxy is set the
// reverse SOCKS5 listener is enabled. The server serves /debug/pprof on a
// dedicated port so the sampler can read exact goroutine counts. extra
// carries ordinary ops flags (e.g. -proxy-buf-bytes) for rig tuning.
func soakStartServer(t *testing.T, domain, secret string, allowProxy bool, extra ...string) *soakServer {
	t.Helper()
	dnsPort, releaseDNSPort := soakReserveDNSPort(t)
	s := &soakServer{
		logs:    &logSpy{},
		domain:  domain,
		secret:  secret,
		dnsPort: dnsPort,
		pprofAdr: fmt.Sprintf(
			"127.0.0.1:%d", soakFreeTCPPort(t)),
		dataDir: t.TempDir(),
	}
	if allowProxy {
		s.socksAdr = fmt.Sprintf("127.0.0.1:%d", soakFreeTCPPort(t))
	}
	s.extra = extra
	releaseDNSPort()
	s.spawn(t)
	t.Cleanup(func() { s.kill9() })
	return s
}

// spawn starts one server process with the rig's fixed ports.
func (s *soakServer) spawn(t *testing.T) {
	t.Helper()
	args := []string{
		"-d", s.domain, "-p", s.secret,
		"-l", "127.0.0.1", "-port", fmt.Sprint(s.dnsPort),
		"-data-dir", s.dataDir,
		"-pprof-addr", s.pprofAdr,
	}
	if s.socksAdr != "" {
		args = append(args, "-allow-proxy", "-socks-listen", s.socksAdr)
	}
	args = append(args, s.extra...)
	cmd := exec.Command(soakBin(t, "gdns2tcp"), args...)
	cmd.Stdout = s.logs
	cmd.Stderr = s.logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()
}

// kill9 SIGKILLs the current server process and reaps it, exactly as an
// OOM-kill or crash would. Idempotent.
func (s *soakServer) kill9() {
	s.mu.Lock()
	cmd := s.cmd
	s.cmd = nil
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

// restart brings the server back on the same ports after kill9().
func (s *soakServer) restart(t *testing.T) {
	t.Helper()
	s.spawn(t)
}

// pid returns the current server process id (0 when down).
func (s *soakServer) pid() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

// soakClientArgs are the gdns2tcp-client arguments aimed at this server,
// optionally through an intermediate DNS stub port.
func (s *soakServer) soakClientArgs(secret string, dnsPort int) []string {
	return []string{
		"-d", s.domain, "-p", secret,
		"-ds", "127.0.0.1", "-dp", fmt.Sprint(dnsPort),
		"-retries", "5",
	}
}

// waitReady polls the server with a client -list until it answers. The
// probe runs against dnsPort so readiness can also be checked through a
// stub forwarder.
func (s *soakServer) waitReady(t *testing.T, secret string, dnsPort int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, err := soakRun(t, 15*time.Second, soakBin(t, "gdns2tcp-client"),
			append(s.soakClientArgs(secret, dnsPort), "-list")...)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			lines := s.logs.Lines()
			if len(lines) > 20 {
				lines = lines[len(lines)-20:]
			}
			t.Fatalf("server never became ready (through 127.0.0.1:%d): %v\nlast server log lines:\n%v",
				dnsPort, err, lines)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// soakAgent wraps the gdns2tcp-client-proxy binary (the tunnel agent).
type soakAgent struct {
	cmd        *exec.Cmd
	logs       *logSpy
	metricsAdr string
}

// soakStartAgent launches the agent with its DNS path pointed at
// dnsHost:dnsPort (direct server port or a stub forwarder). The agent
// serves /metrics so the sampler can read worker/stream counters.
func soakStartAgent(t *testing.T, domain, secret, dnsHost string, dnsPort int, extra ...string) *soakAgent {
	t.Helper()
	a := &soakAgent{
		logs:       &logSpy{},
		metricsAdr: fmt.Sprintf("127.0.0.1:%d", soakFreeTCPPort(t)),
	}
	args := []string{
		"-d", domain, "-p", secret,
		"-ds", dnsHost, "-dp", fmt.Sprint(dnsPort),
		"-poll-min", "20ms", "-poll-max", "100ms",
		"-max-conn", "12", "-retries", "5",
		"-metrics-addr", a.metricsAdr,
	}
	args = append(args, extra...)
	cmd := exec.Command(soakBin(t, "gdns2tcp-client-proxy"), args...)
	cmd.Stdout = a.logs
	cmd.Stderr = a.logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	a.cmd = cmd
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	// The metrics endpoint comes up after the startup DNS probe; wait for
	// it so counter snapshots are deterministic.
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for {
		if _, err := agentGauge(a.metricsAdr, "uptime_seconds"); err == nil {
			break
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent /metrics never came up on %s: %v\nagent log: %v", a.metricsAdr, lastErr, a.logs.Lines())
		}
		time.Sleep(100 * time.Millisecond)
	}
	return a
}

func (a *soakAgent) pid() int { return a.cmd.Process.Pid }

// counters snapshots the agent's chaos-evidence counters from /metrics.
func (a *soakAgent) counters(t *testing.T) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, n := range []string{
		"axchg_transport_fails_total",
		"axchg_fatal_fails_total",
		"query_timeouts_total",
		"streams_opened_total",
	} {
		v, err := agentGauge(a.metricsAdr, n)
		if err != nil {
			t.Fatalf("agent metrics %s: %v", n, err)
		}
		out[n] = v
	}
	return out
}
