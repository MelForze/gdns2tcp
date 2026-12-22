package main

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gdns2tcp/internal/dnshelpers"
)

// TestAgentPollOpenTargetBase32ErrorSignatures covers the agent-side
// surface of the "illegal base32 data at input byte N" family: the OPEN
// response target is base32 and a mutated or skewed label must fail with
// the "decode target: ..." wrapper and the exact byte index — this is
// what shows up in the agent log when the poll answer is corrupted or a
// server/client build skew sends the wrong alphabet.
func TestAgentPollOpenTargetBase32ErrorSignatures(t *testing.T) {
	const target = "127.0.0.1:8080"
	const cid = "0123456789abcdef"
	enc := dnshelpers.B32LowerNoPad.EncodeToString([]byte(target))
	upper := strings.ToUpper(enc)

	var mu sync.Mutex
	served := ""
	setServed := func(v string) {
		mu.Lock()
		defer mu.Unlock()
		served = v
	}
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		return served, true
	})
	mode := &atomic.Int32{}
	cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode}
	resolver := newTxtResolver(cfg)
	defer resolver.close()

	t.Run("lowercase target decodes", func(t *testing.T) {
		setServed("V3 OPEN " + cid + " " + enc)
		_, gotTarget, _, _, err := agentPollVersioned(cfg, resolver)
		if err != nil || gotTarget != target {
			t.Fatalf("got %q err %v, want %q", gotTarget, err, target)
		}
	})
	t.Run("legacy uppercase target decodes", func(t *testing.T) {
		setServed("V3 OPEN " + cid + " " + upper)
		_, gotTarget, _, _, err := agentPollVersioned(cfg, resolver)
		if err != nil || gotTarget != target {
			t.Fatalf("got %q err %v, want %q", gotTarget, err, target)
		}
	})

	errorCases := []struct {
		name    string
		payload string
		errIdx  int
	}{
		{"corrupt char", enc[:5] + "1" + enc[6:], 5},
		{"hyphen mutation", enc[:9] + "-" + enc[10:], 9},
		{"base64 contamination", enc[:3] + "+" + enc[4:], 3},
		{"base64url contamination", enc[:7] + "_" + enc[8:], 7},
		{"uppercase corrupt keeps index", upper[:13] + "0" + upper[14:], 13},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			setServed("V3 OPEN " + cid + " " + tc.payload)
			_, _, _, _, err := agentPollVersioned(cfg, resolver)
			if err == nil {
				t.Fatal("expected decode error")
			}
			want := "decode target: illegal base32 data at input byte " + itoa(tc.errIdx)
			if err.Error() != want {
				t.Fatalf("got %q, want %q", err.Error(), want)
			}
		})
	}
}

// itoa avoids a strconv import for a handful of test constants.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
