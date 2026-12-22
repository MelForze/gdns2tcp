package main

import (
	"flag"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// D1 environment overrides: explicit flag > GDNS2TCP_* env > built-in default.
// applyEnvOverrides reuses each flag's own Value.Set for parsing, so every type
// (string/int/duration/bool) is covered by the same rule.

func TestApplyEnvOverridesSignalPrecedence(t *testing.T) {
	set := flag.NewFlagSet("t", flag.ContinueOnError)
	domain := set.String("domain", "", "")
	pollMin := set.Duration("poll-min", 20*time.Millisecond, "")
	maxConn := set.Int("max-conn", 32, "")
	tcp := set.Bool("tcp", false, "")

	t.Setenv("GDNS2TCP_DOMAIN", "env.example.com")
	t.Setenv("GDNS2TCP_POLL_MIN", "50ms")
	t.Setenv("GDNS2TCP_MAX_CONN", "7")
	t.Setenv("GDNS2TCP_TCP", "true")

	// Nothing set explicitly: every env value lands.
	applyEnvOverrides(set)
	if *domain != "env.example.com" || *pollMin != 50*time.Millisecond ||
		*maxConn != 7 || !*tcp {
		t.Fatalf("env overrides not applied: domain=%q pollMin=%s maxConn=%d tcp=%v",
			*domain, *pollMin, *maxConn, *tcp)
	}

	// Explicit flags win over env.
	set2 := flag.NewFlagSet("t2", flag.ContinueOnError)
	domain2 := set2.String("domain", "cmd.example.org", "")
	pollMin2 := set2.Duration("poll-min", 20*time.Millisecond, "")
	t.Setenv("GDNS2TCP_DOMAIN", "env.example.com")
	t.Setenv("GDNS2TCP_POLL_MIN", "50ms")
	set2.Set("domain", "cmd.example.org")
	set2.Set("poll-min", "90ms")
	applyEnvOverrides(set2)
	if *domain2 != "cmd.example.org" {
		t.Fatalf("explicit -domain overwritten by env: %q", *domain2)
	}
	if *pollMin2 != 90*time.Millisecond {
		t.Fatalf("explicit -poll-min overwritten by env: %s", *pollMin2)
	}
}

func TestApplyEnvOverridesAliasGroupExplicitWins(t *testing.T) {
	set := flag.NewFlagSet("t", flag.ContinueOnError)
	domain := set.String("domain", "", "")
	alias := set.String("d", "", "") // shares the same cfg field in real use
	_ = alias

	t.Setenv("GDNS2TCP_D", "from-alias-env.example")
	// The user explicitly set -domain on the command line; the env override
	// for the alias (-d) must NOT win over that explicit choice.
	set.Set("domain", "cmd.example.com")
	applyEnvOverrides(set)
	if *domain != "cmd.example.com" {
		t.Fatalf("explicit -domain overwritten via alias env: %q", *domain)
	}
}

func TestApplyEnvOverridesMalformedValueWarnsAndKeepsDefault(t *testing.T) {
	set := flag.NewFlagSet("t", flag.ContinueOnError)
	pollMin := set.Duration("poll-min", 20*time.Millisecond, "")
	maxConn := set.Int("max-conn", 32, "")

	t.Setenv("GDNS2TCP_POLL_MIN", "not-a-duration")
	t.Setenv("GDNS2TCP_MAX_CONN", "also-not-an-int")

	applyEnvOverrides(set) // must not panic or abort
	if *pollMin != 20*time.Millisecond {
		t.Fatalf("malformed duration silently applied: %s", *pollMin)
	}
	if *maxConn != 32 {
		t.Fatalf("malformed int silently applied: %d", *maxConn)
	}
}

func TestEnvKeyNaming(t *testing.T) {
	if got := envKey("poll-min"); got != "GDNS2TCP_POLL_MIN" {
		t.Fatalf("envKey(poll-min)=%q", got)
	}
	if got := envKey("reverse-allow-cidr"); got != "GDNS2TCP_REVERSE_ALLOW_CIDR" {
		t.Fatalf("envKey(reverse-allow-cidr)=%q", got)
	}
}

func TestStatusSnapshotCarriesKeyState(t *testing.T) {
	cfg := &config{
		domain:       "files.example.com",
		maxConn:      8,
		protocolMode: &atomic.Int32{},
		metrics:      newAgentMetrics(),
	}
	cfg.protocolMode.Store(agentProtocolV4)
	sel := &dnsSelection{server: "127.0.0.1:55399", source: dnsSelectionExplicit}
	s := statusSnapshot(cfg, sel)
	for _, want := range []string{
		"domain=files.example.com",
		"dns=127.0.0.1:55399(explicit)",
		"proto=v4",
		"tunnels=0/8",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("snapshot missing %q:\n%s", want, s)
		}
	}
}
