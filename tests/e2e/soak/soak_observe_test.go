package soak

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- logs

// soakFatalPattern matches process-log lines that indicate a crashed or
// corrupted Go process. The soak asserts these never appear on quiet runs.
var soakFatalPattern = regexp.MustCompile(
	`panic:|fatal error:|runtime error:|SIGSEGV|SIGBUS|invalid memory address|` +
		`concurrent map|all goroutines are asleep|concurrent request|stack overflow`)

// soakErrorPattern is the softer "no errors" heuristic for quiet (no-chaos)
// runs. Expected startup traffic uses "warning:", which is not matched.
var soakErrorPattern = regexp.MustCompile(`(?i)\berror\b|\bfailed\b|\bfailure\b|refused|broken pipe`)

// logSpy captures a process's combined stdout+stderr for later scanning.
type logSpy struct {
	mu    sync.Mutex
	lines []string
	cur   []byte
}

func (s *logSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur = append(s.cur, p...)
	for {
		i := indexByte(s.cur, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(s.cur[:i]), "\r")
		s.lines = append(s.lines, line)
		s.cur = s.cur[i+1:]
	}
	return len(p), nil
}

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// Lines returns a snapshot of complete lines captured so far.
func (s *logSpy) Lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.lines))
	copy(out, s.lines)
	return out
}

// Scan returns lines matching re, capped at max entries.
func (s *logSpy) Scan(re *regexp.Regexp, max int) []string {
	var hits []string
	for _, ln := range s.Lines() {
		if re.MatchString(ln) {
			hits = append(hits, ln)
			if max > 0 && len(hits) >= max {
				break
			}
		}
	}
	return hits
}

// assertQuiet greps captured logs for fatal and error patterns and fails
// with the offending lines. skipErrors leaves the report-only path open.
func assertQuiet(t *testing.T, name string, spy *logSpy, wantErrors bool) {
	t.Helper()
	if hits := spy.Scan(soakFatalPattern, 10); len(hits) > 0 {
		t.Fatalf("%s: panic-class log lines:\n%s", name, strings.Join(hits, "\n"))
	}
	if !wantErrors {
		if hits := spy.Scan(soakErrorPattern, 10); len(hits) > 0 {
			t.Fatalf("%s: unexpected error-class log lines:\n%s", name, strings.Join(hits, "\n"))
		}
	}
}

// ------------------------------------------------------------ procfs

// requireProcfs skips the calling test with a clear reason when /proc is
// not available (non-Linux hosts).
func requireProcfs(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skipf("skipping: /proc/<pid>/status unavailable on this host (%v); RSS/thread sampling needs procfs (Linux)", err)
	}
}

// procStatusField parses /proc/<pid>/status for an integer field
// (e.g. "VmRSS" in kB, "Threads").
func procStatusField(pid int, key string) (int64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(ln, key+":") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 2 {
			return 0, fmt.Errorf("malformed status line %q", ln)
		}
		v, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			return 0, err
		}
		return v, nil
	}
	return 0, fmt.Errorf("field %q not found", key)
}

func procRSSKiB(pid int) (int64, error)  { return procStatusField(pid, "VmRSS") }
func procThreads(pid int) (int64, error) { return procStatusField(pid, "Threads") }

// --------------------------------------------------------- endpoints

var soakHTTP = &http.Client{Timeout: 3 * time.Second}

// pprofGoroutines scrapes /debug/pprof/goroutine?debug=1 and parses the
// "goroutine profile: total N" header. Only the gdns2tcp server binary
// exposes pprof (-pprof-addr).
func pprofGoroutines(addr string) (int, error) {
	resp, err := soakHTTP.Get("http://" + addr + "/debug/pprof/goroutine?debug=1")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	// First line: "goroutine profile: total N".
	for _, ln := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(ln, "goroutine profile: total ") {
			continue
		}
		return strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "goroutine profile: total ")))
	}
	return 0, fmt.Errorf("goroutine profile header not found")
}

// agentGauge reads a gdns2tcp_agent_* gauge from the agent /metrics
// endpoint (Prometheus text format).
func agentGauge(addr, name string) (float64, error) {
	resp, err := soakHTTP.Get("http://" + addr + "/metrics")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	want := "gdns2tcp_agent_" + name + " "
	for _, ln := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(ln, want) {
			continue
		}
		return strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(ln, want)), 64)
	}
	return 0, fmt.Errorf("gauge %q not found", name)
}
