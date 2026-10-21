//go:build bench_e2e

// Isolation harness for the reverse-SOCKS5 UDP bulk-throughput decay
// measured in the optimization audit (46.6 Mbps at a 1 MiB echo → 25.8 Mbps
// at 100 MiB; OPT-008). Instead of one large payload, this test pushes K
// equal segments through ONE tunnel and times each segment separately:
//
//   - progressive per-segment slowdown ⇒ state that grows with sequence
//     space (reorder buffers, per-cid maps, GC pressure);
//   - uniform per-segment rates ⇒ a constant large-size effect;
//   - the direct-echo control rules out harness artifacts (the control
//     pushes the same segmentation straight into the echo target with no
//     SOCKS and no DNS tunnel).
//
// MemStats deltas per segment bound the GC contribution.
package main

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestSOCKSDecayIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	const (
		segments = 10
		segBytes = 10 << 20
	)

	dnsIP, dnsPort, socksAddr, secret := startEmbeddedServer(t)
	upstream := echoUpstream(t)

	agentCfg := config{
		domain:        "files.test",
		pass:          secret,
		dnsServer:     dnsIP,
		dnsPort:       dnsPort,
		pollMin:       2 * time.Millisecond,
		pollMax:       20 * time.Millisecond,
		maxConn:       4,
		retries:       3,
		targetTimeout: 2 * time.Second,
	}
	_ = startTestAgent(t, agentCfg)
	op := socks5Connect(t, socksAddr, secret, upstream)
	defer op.Close()

	payload := make([]byte, segBytes)
	for i := range payload {
		payload[i] = byte(i*7 ^ (i >> 8))
	}

	segmentRates(t, "tunnel", segments, segBytes, op, payload, func(seg int, rate float64, gcDelta uint32, pauseDelta time.Duration, heapMB uint64) {
		t.Logf("tunnel  segment %2d: %6.2f Mbps | GC +%d pauses +%.1f ms | HeapAlloc %3d MB",
			seg, rate, gcDelta, float64(pauseDelta)/1e6, heapMB)
	})

	// Control: identical segmentation straight into the echo target.
	direct, err := net.Dial("tcp", upstream)
	if err != nil {
		t.Fatalf("dial echo directly: %v", err)
	}
	defer direct.Close()
	segmentRates(t, "direct", segments, segBytes, direct, payload, func(seg int, rate float64, gcDelta uint32, pauseDelta time.Duration, heapMB uint64) {
		t.Logf("direct  segment %2d: %6.2f Mbps", seg, rate)
	})
}

func segmentRates(t *testing.T, label string, segments, segBytes int, conn net.Conn, payload []byte, logFn func(seg int, rate float64, gcDelta uint32, pauseDelta time.Duration, heapMB uint64)) {
	t.Helper()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	gc0, pause0 := ms.NumGC, ms.PauseTotalNs
	for seg := 1; seg <= segments; seg++ {
		writeErr := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			writeErr <- err
		}()
		got := make([]byte, segBytes)
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		start := time.Now()
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("%s segment %d: read echo: %v", label, seg, err)
		}
		elapsed := time.Since(start)
		if err := <-writeErr; err != nil {
			t.Fatalf("%s segment %d: write: %v", label, seg, err)
		}
		rate := float64(segBytes*2*8) / 1_000_000 / elapsed.Seconds()
		runtime.ReadMemStats(&ms)
		logFn(seg, rate, ms.NumGC-gc0, time.Duration(ms.PauseTotalNs-pause0), ms.HeapAlloc>>20)
		gc0, pause0 = ms.NumGC, ms.PauseTotalNs
	}
}
