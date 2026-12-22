package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

func testStreamSession(t *testing.T) *tunnelSession {
	t.Helper()
	aead, err := gproxy.SessionAEAD("secret", "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	comp, err := gproxy.GetCompressor()
	if err != nil {
		t.Fatal(err)
	}
	return &tunnelSession{
		aead:       aead,
		sessionKey: protocol.DeriveSessionKey("secret", "0123456789abcdef"),
		compressor: comp,
	}
}

// schemaWarmup builds a schema-stationary warmup with varying ids — the A5
// content class, and the fixture the adaptive ship gate (item 1) must find
// worth shipping.
func schemaWarmup() []byte {
	warmup := make([]byte, 0, gproxy.StreamDictWarmup)
	for i := 0; len(warmup) < gproxy.StreamDictWarmup; i++ {
		warmup = append(warmup, fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`+"\n", uint64(i)*2654435761, i, i%97)...)
	}
	return warmup
}

// randomWarmup builds an incompressible warmup (deterministic xorshift) —
// no dictionary can beat a raw fallback on it, so the adaptive ship gate
// (item 1) must skip it.
func randomWarmup() []byte {
	warmup := make([]byte, gproxy.StreamDictWarmup)
	x := uint64(0x243F6A8885A308D3)
	for i := range warmup {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		warmup[i] = byte(x)
	}
	return warmup
}

// TestAdictQueryFitsQNAME pins that every adict fragment query of a full
// dictionary fits the 253-char DNS name limit — worst-case nonce width, the
// widest offset/total hex labels, both wire shapes (full cid and slot).
// The adaptive fragment sizing must shrink on hostile zones and refuse
// outright where even the minimum cannot fit, rather than emit names a
// resolver would drop.
func TestAdictQueryFitsQNAME(t *testing.T) {
	ts := testStreamSession(t)
	dict := make([]byte, gproxy.StreamDictLen)
	cases := []struct {
		domain string
		label  string
	}{
		{"files.melforze.ru", "production zone"},
		{"files.test", "short zone"},
		{strings.Repeat("a", 60) + ".example.com", "hostile zone"},
	}
	for _, tc := range cases {
		size := pickAdictFragBytes(tc.domain, ts, "0123456789abcdef", len(dict))
		if size == 0 {
			continue // configured behavior: skip the dictionary on this zone
		}
		for wire := 0; wire < 2; wire++ {
			cid := "0123456789abcdef"
			if wire == 1 {
				ts.slot = "abc" // compact wire
			}
			for off := 0; off < len(dict); off += size {
				end := off + size
				if end > len(dict) {
					end = len(dict)
				}
				name := adictFragName(tc.domain, ts, cid, dict, off, end, ^uint64(0))
				if off == 0 {
					t.Logf("%s wire=%d frag=%d name=%d chars", tc.label, wire, size, len(name))
				}
				if len(name) > 253 {
					t.Fatalf("%s wire=%d off=%d adict QNAME %d chars > 253 (frag=%d)", tc.label, wire, off, len(name), size)
				}
				if !strings.Contains(name, ".adict.") {
					t.Fatalf("name %q must carry the adict command label", name)
				}
			}
		}
		t.Logf("%s %q: frag=%dB", tc.label, tc.domain, size)
	}
	// The production zone must keep the full fragment size — a silent
	// shrink there would mean wasted DNS rounds on the common path.
	if got := pickAdictFragBytes("files.melforze.ru", ts, "0123456789abcdef", gproxy.StreamDictLen); got != adictFragBytes {
		t.Fatalf("production-zone frag=%d, want the full %d", got, adictFragBytes)
	}
	// The hostile zone must either shrink or cleanly refuse.
	hostile := strings.Repeat("a", 60) + ".example.com"
	if got := pickAdictFragBytes(hostile, ts, "0123456789abcdef", gproxy.StreamDictLen); got > adictFragBytes {
		t.Fatalf("hostile-zone frag=%d exceeds the cap", got)
	}
}

// TestShipStreamDictAcksInstallCodec covers the happy path against a stub
// resolver: all fragments acked -> the stream codec is armed and 0x03 frames
// start flowing. And the fail-safe twin: an explicit error from the peer
// leaves 0x03 emission off, so the stream quietly keeps its old frames.
func TestShipStreamDictAcksInstallCodec(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply string // "@" = echo DONE <fp> from the query's own fp label
		want3 bool
	}{
		{"acked", "@", true},
		{"ok-only-never-confirmed", "OK", false},
		{"done-wrong-fp", "DONE deadbeef", false},
		{"gone", "GONE", false},
		{"peer-rejects", "ERR malformed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var adictQueries atomic.Int32
			ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
				if strings.Contains(name, ".adict.") {
					adictQueries.Add(1)
					reply := tc.reply
					if reply == "@" {
						// A healthy v5 peer confirms the install with the
						// fingerprint of what it assembled — the fragment
						// QNAME carries it at label #5 (see adictFragName).
						reply = "DONE " + strings.Split(name, ".")[4]
					}
					return reply, true
				}
				return "", false
			})
			mode := &atomic.Int32{}
			mode.Store(agentProtocolV5)
			cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode, zstdStreamDict: true}
			resolver := newTxtResolver(cfg)
			defer resolver.close()
			ts := testStreamSession(t)

			gproxy.EnableDictionaryCompression(true)
			defer gproxy.EnableDictionaryCompression(false)

			// Schema-stationary warmup with varying ids: the derived
			// dictionary matches the probe below AND clears the adaptive
			// ship gate (item 1) — this test doubles as the gate's
			// end-to-end "worth it" fixture.
			warmup := schemaWarmup()
			maybeShipStreamDict(cfg, resolver, ts, "0123456789abcdef", warmup)
			deadline := time.Now().Add(5 * time.Second)
			for ts.codec.Load() == nil && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if ts.codec.Load() == nil {
				t.Fatal("stream codec was never installed")
			}
			// Wait for the async ship to settle, then check the frame kind:
			// 0x03 must appear exactly when the peer acked the dictionary.
			probe := []byte(`{"id":"0123456789abcdef","seq":424242,"status":"ok","session":"alive","payload":"chunk-5","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`)
			var flag byte
			for time.Now().Before(deadline) {
				flag = ts.codecNow().Encode(probe)[0]
				if tc.want3 && flag == 0x03 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if tc.want3 && flag != 0x03 {
				t.Fatalf("frame flag=%#x, want 0x03 (adict queries=%d)", flag, adictQueries.Load())
			}
			if !tc.want3 && flag == 0x03 {
				t.Fatal("0x03 frames emitted although the peer never acked the dictionary")
			}
			if tc.want3 {
				expect := gproxy.StreamDictLen / adictFragBytes
				if int(adictQueries.Load()) < expect {
					t.Fatalf("adict queries=%d, want >= %d", adictQueries.Load(), expect)
				}
			}
		})
	}
}

// TestMaybeShipStreamDictSkipsIncompressibleStream pins the item (1) gate in
// the ship path: an incompressible warmup whose stream dictionary cannot
// beat the fallback encoding must NOT install a codec and must NOT send a
// single adict query — silent skip, current codec untouched. With
// StreamDictAdaptiveSelect flipped off the very same warmup must ship
// unconditionally (the pre-item-(1) behavior).
func TestMaybeShipStreamDictSkipsIncompressibleStream(t *testing.T) {
	var adictQueries atomic.Int32
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		if strings.Contains(name, ".adict.") {
			adictQueries.Add(1)
			return "OK", true
		}
		return "", false
	})
	mode := &atomic.Int32{}
	mode.Store(agentProtocolV5)
	cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode, zstdStreamDict: true}
	resolver := newTxtResolver(cfg)
	defer resolver.close()
	ts := testStreamSession(t)

	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)

	warmup := randomWarmup()
	maybeShipStreamDict(cfg, resolver, ts, "0123456789abcdef", warmup)
	// The skip path is synchronous; give a (wrong) async ship a moment to
	// make noise before asserting silence.
	time.Sleep(100 * time.Millisecond)
	if ts.codec.Load() != nil {
		t.Fatal("stream codec installed although the dictionary cannot beat the fallback encoding")
	}
	if adictQueries.Load() != 0 {
		t.Fatalf("adict shipped to a stream the gate refused (%d queries)", adictQueries.Load())
	}

	// Isolation knob: StreamDictAdaptiveSelect=false restores unconditional
	// shipping — the same warmup must now install and ship.
	gproxy.StreamDictAdaptiveSelect = false
	maybeShipStreamDict(cfg, resolver, ts, "0123456789abcdef", warmup)
	gproxy.StreamDictAdaptiveSelect = true
	deadline := time.Now().Add(5 * time.Second)
	for ts.codec.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if ts.codec.Load() == nil {
		t.Fatal("StreamDictAdaptiveSelect=false must install the codec unconditionally")
	}
	for adictQueries.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if adictQueries.Load() == 0 {
		t.Fatal("StreamDictAdaptiveSelect=false must ship the dictionary")
	}
}

// stubAdictResolver starts a TXT stub answering every adict query after
// delay, tracking the maximum number of concurrently in-flight adict
// handler invocations (the fragments-in-flight width item (2) controls).
// It answers like a v5 peer: "DONE <fp>" taken from the query's own
// fingerprint label — the install confirmation the ship now requires.
func stubAdictResolver(t *testing.T, delay time.Duration) (*txtResolver, *atomic.Int32, config) {
	t.Helper()
	var inFlight, maxFlight atomic.Int32
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		if !strings.Contains(name, ".adict.") {
			return "", false
		}
		n := inFlight.Add(1)
		for {
			m := maxFlight.Load()
			if n <= m || maxFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(delay)
		inFlight.Add(-1)
		return "DONE " + strings.Split(name, ".")[4], true
	})
	cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, zstdStreamDict: true}
	return newTxtResolver(cfg), &maxFlight, cfg
}

// TestAdictParallelScalesOnHighRTT pins item (2) end to end on a
// HIGH-latency stub (delay ~ 60 ms/fragment): after the 8-wide probe wave
// the ladder must widen past the historical width, so more than 8 fragments
// are in flight simultaneously — but never past the adictParallelMax cap.
func TestAdictParallelScalesOnHighRTT(t *testing.T) {
	resolver, maxFlight, cfg := stubAdictResolver(t, 60*time.Millisecond)
	defer resolver.close()
	ts := testStreamSession(t)
	dict := gproxy.BuildStreamDict(schemaWarmup())
	if dict == nil {
		t.Fatal("no dictionary from schema warmup")
	}
	if !shipStreamDict(cfg, resolver, ts, "0123456789abcdef", dict) {
		t.Fatal("shipStreamDict must succeed against an OK stub")
	}
	if got := maxFlight.Load(); got <= adictParallelMin {
		t.Fatalf("max in-flight=%d on an RTT-bound link, want > %d (adaptive widen)", got, adictParallelMin)
	} else if got > adictParallelMax {
		t.Fatalf("max in-flight=%d exceeds the cap %d", got, adictParallelMax)
	}
}

// TestAdictParallelKnobForcesLegacyWidth pins the item (2) isolation knob:
// with AdictAdaptiveParallel off the SAME high-latency stub must see the
// historical 8-wide (serial-ish) upload — no widening regardless of RTT.
func TestAdictParallelKnobForcesLegacyWidth(t *testing.T) {
	resolver, maxFlight, cfg := stubAdictResolver(t, 40*time.Millisecond)
	defer resolver.close()
	ts := testStreamSession(t)
	dict := gproxy.BuildStreamDict(schemaWarmup())
	if dict == nil {
		t.Fatal("no dictionary from schema warmup")
	}
	gproxy.AdictAdaptiveParallel = false
	ok := shipStreamDict(cfg, resolver, ts, "0123456789abcdef", dict)
	gproxy.AdictAdaptiveParallel = true // restored only after the ship joined
	if !ok {
		t.Fatal("shipStreamDict must succeed against an OK stub")
	}
	if got := maxFlight.Load(); got > adictParallelMin {
		t.Fatalf("max in-flight=%d with AdictAdaptiveParallel=false, want <= %d", got, adictParallelMin)
	}
}

// TestAdictParallelLadder pins the item (2) decision table and the loss
// backoff as pure functions of (fragment count, probed RTT): below the
// latency-bound threshold the historical width survives; above it the
// narrowest ladder rung that fits adictShipBudget is chosen; loss steps one
// rung down toward the floor and never below it.
func TestAdictParallelLadder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		nFrags int
		rtt    time.Duration
		want   int
	}{
		{"low RTT keeps the historical width", 32, 10 * time.Millisecond, adictParallelMin},
		{"just below the latency-bound line", 32, adictLatencyBoundRTT - time.Millisecond, adictParallelMin},
		{"latency-bound widens one rung", 32, 45 * time.Millisecond, 16},
		{"mid RTT stays on the budget-fitting rung", 32, 80 * time.Millisecond, 16},
		{"extreme RTT saturates the ladder", 32, 300 * time.Millisecond, adictParallelMax},
		{"hostile-zone fragment counts widen harder", 128, 60 * time.Millisecond, adictParallelMax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := adictParallelFor(tc.nFrags, tc.rtt); got != tc.want {
				t.Fatalf("adictParallelFor(%d, %v)=%d, want %d", tc.nFrags, tc.rtt, got, tc.want)
			}
		})
	}

	// Isolation knob: off pins every RTT to the floor.
	gproxy.AdictAdaptiveParallel = false
	if got := adictParallelFor(32, time.Second); got != adictParallelMin {
		t.Fatalf("AdictAdaptiveParallel=false: got %d, want %d", got, adictParallelMin)
	}
	gproxy.AdictAdaptiveParallel = true

	for _, tc := range []struct{ in, want int }{
		{adictParallelMax, 24}, // 32 -> 24
		{24, 16},
		{16, adictParallelMin},
		{adictParallelMin, adictParallelMin}, // floor never goes below
		{12, adictParallelMin},               // off-ladder values snap to the floor
		{99, 24},                             // above the cap: clamped to 32 first
	} {
		if got := adictParallelBackoff(tc.in); got != tc.want {
			t.Fatalf("adictParallelBackoff(%d)=%d, want %d", tc.in, got, tc.want)
		}
	}

	if got := adictMedianRTT([]time.Duration{30 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}); got != 20*time.Millisecond {
		t.Fatalf("median=%v, want 20ms (unsorted input)", got)
	}
	if got := adictMedianRTT(nil); got != 0 {
		t.Fatalf("median of nothing=%v, want 0", got)
	}
}
