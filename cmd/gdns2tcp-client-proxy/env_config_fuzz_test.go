package main

import (
	"flag"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// D1 fuzz targets: applyEnvOverrides must never panic or corrupt a field when
// fed arbitrary garbage, and statusSnapshot must stay total (nil-safe, no
// division/parse traps) on whatever partial state it is handed.

func FuzzApplyEnvOverrides(f *testing.F) {
	f.Add("not-a-duration", "7", "true")
	f.Add("30s", "-1", "TRUE")
	f.Add("", "", "yes")
	f.Add("5ms", "abc", "1")
	f.Fuzz(func(t *testing.T, durVal, intVal, boolVal string) {
		// NUL-input guard (found live by this very target): t.Setenv
		// refuses a value containing a NUL byte ("setenv: invalid argument")
		// before applyEnvOverrides even runs. Real env vars cannot carry NUL
		// either (the kernel cannot express it), so such inputs are out of
		// scope -- skip instead of failing the run.
		if strings.ContainsAny(durVal, "\x00") || strings.ContainsAny(intVal, "\x00") ||
			strings.ContainsAny(boolVal, "\x00") {
			t.Skip()
		}
		set := flag.NewFlagSet("fuzz", flag.ContinueOnError)
		pollMin := set.Duration("poll-min", 20*time.Millisecond, "")
		maxConn := set.Int("max-conn", 32, "")
		idle := set.Bool("idle-pace", true, "")

		t.Setenv("GDNS2TCP_POLL_MIN", durVal)
		t.Setenv("GDNS2TCP_MAX_CONN", intVal)
		t.Setenv("GDNS2TCP_IDLE_PACE", boolVal)

		applyEnvOverrides(set) // must not panic

		// A parseable value is applied exactly; an unparseable one must leave
		// the default untouched (stdlib flag.Value.Set zero-rules the target
		// on a parse error, so applyEnvOverrides rolls it back explicitly).
		if want, err := time.ParseDuration(durVal); err == nil {
			if *pollMin != want {
				t.Fatalf("parseable duration mishandled: got %s want %s", *pollMin, want)
			}
		} else if *pollMin != 20*time.Millisecond {
			t.Fatalf("unparseable duration corrupted default: got %s", *pollMin)
		}
		if got, err := strconv.ParseInt(intVal, 0, strconv.IntSize); err == nil {
			if *maxConn != int(got) {
				t.Fatalf("parseable int mishandled: got %d want %d", *maxConn, int(got))
			}
		} else if *maxConn != 32 {
			t.Fatalf("unparseable int corrupted default: got %d", *maxConn)
		}
		if parsed, err := strconv.ParseBool(boolVal); err == nil {
			if *idle != parsed {
				t.Fatalf("parseable bool mishandled: got %v want %v", *idle, parsed)
			}
		} else if *idle != true {
			t.Fatalf("unparseable bool corrupted default: got %v", *idle)
		}
	})
}

func FuzzStatusSnapshot(f *testing.F) {
	f.Add("files.example.com", int32(agentProtocolV4), true)
	f.Add("", int32(agentProtocolLegacy), false)
	f.Fuzz(func(t *testing.T, domain string, proto int32, withMetrics bool) {
		cfg := &config{domain: domain, maxConn: 8, protocolMode: &atomic.Int32{}}
		cfg.protocolMode.Store(proto)
		if withMetrics {
			cfg.metrics = newAgentMetrics()
		}
		// Both selection states, and a nil one, must be renderable without
		// panicking (the Unix dumper calls this from a signal handler — a
		// panic there would take the whole agent down).
		s := statusSnapshot(cfg, nil)
		if !strings.Contains(s, "[gdns2tcp-agent]") {
			t.Fatalf("snapshot missing identity marker:\n%s", s)
		}
		sel := &dnsSelection{server: "127.0.0.1:53", source: dnsSelectionExplicit}
		s2 := statusSnapshot(cfg, sel)
		if !strings.Contains(s2, "dns=127.0.0.1:53(explicit)") {
			t.Fatalf("snapshot missing dns source label:\n%s", s2)
		}
	})
}
