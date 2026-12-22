package main

import (
	"encoding/base32"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// This file pins the agent side of the C1 ADDITIONAL-section uplink at the
// wire level: a multi-chunk awrite run rides ONE query whose ADDITIONAL
// record carries the framed sealed chunks (no data labels in the QNAME), the
// "ACK <maxSeq>" echo advances the job cursor past the whole run — and a
// peer/route that cannot carry the bundle ("ERR malformed") triggers a
// silent downgrade that re-sends the IDENTICAL sealed bytes as classic QNAME
// labels.

// axchgUplinkCapture is one observed axchg query at the wire.
type axchgUplinkCapture struct {
	seq      string   // args[1]: the run's highest sequence number (hex)
	labels   []string // classic data labels (empty on a bundled query)
	extraTxt [][]byte // ADDITIONAL TXT char-strings (the framing carrier)
}

// parseAxchgUplinkQuery splits an axchg query into its run presentation:
// QNAME data labels and the ADDITIONAL TXT char-strings, kept separate. It
// reports problems with t.Errorf and false instead of Fatal: it runs on a
// library server goroutine where Fatal would only silence the handler.
func parseAxchgUplinkQuery(t *testing.T, q *dns.Msg) (axchgUplinkCapture, bool) {
	t.Helper()
	var cap axchgUplinkCapture
	if len(q.Question) == 0 {
		t.Errorf("query without a question")
		return cap, false
	}
	name := strings.TrimSuffix(strings.ToLower(q.Question[0].Name), ".")
	labels := strings.Split(name, ".")
	axchgIdx := -1
	for i, l := range labels {
		if l == "axchg" && i >= 3 {
			axchgIdx = i
		}
	}
	if axchgIdx < 3 {
		t.Errorf("no axchg command label in %q", name)
		return cap, false
	}
	end := axchgIdx - 2 // drop nonce + smac
	for end > 2 {
		l := labels[end-1]
		if l == "x-tcp" || strings.HasPrefix(l, "r-") || strings.HasPrefix(l, "a-") {
			end--
			continue
		}
		break
	}
	cap.seq = labels[1]
	cap.labels = append(cap.labels, labels[2:end]...)
	for _, rr := range q.Extra {
		if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET {
			// miekg escapes binary octets in TXT strings at unpack; reverse
			// it exactly like the library's packer would.
			cap.extraTxt = append(cap.extraTxt, dnshelpers.TXTStringParts(txt.Txt)...)
		}
	}
	return cap, true
}

// startAxchgUplinkStub serves real DNS queries over UDP and hands each axchg
// query to reply, which returns the TXT segments to answer with (nil swallows
// the query like a dead forwarding resolver).
func startAxchgUplinkStub(t *testing.T, reply func(cap axchgUplinkCapture, q *dns.Msg) []string) (string, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) == 0 {
			return
		}
		cap, ok := parseAxchgUplinkQuery(t, q)
		if !ok {
			return // reported; answering nothing keeps the error path short
		}
		segments := reply(cap, q)
		if segments == nil {
			return
		}
		response := new(dns.Msg)
		response.SetReply(q)
		response.Authoritative = true
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}}
		txt.Txt = append(txt.Txt, segments...)
		response.Answer = []dns.RR{txt}
		_ = w.WriteMsg(response)
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-done
	})
	addr := pc.LocalAddr().(*net.UDPAddr)
	return "127.0.0.1", strconv.Itoa(addr.Port)
}

// uplinkUnitCfg builds the minimal config driving one agentExchangeJob
// against a stub. timeout is below hedgeMinDelay (120 ms) so exactly one
// query goes out per attempt — no speculative duplicates to disambiguate.
func uplinkUnitCfg(t *testing.T, host, port string) (config, *txtResolver) {
	t.Helper()
	cfg := config{
		domain:         "files.test",
		pass:           "secret",
		dnsServer:      host,
		dnsPort:        port,
		retries:        1,
		protocolMode:   &atomic.Int32{},
		queryScheduler: newFairQueryScheduler(4),
	}
	r := newTxtResolver(cfg)
	t.Cleanup(r.close)
	r.timeout = 50 * time.Millisecond
	return cfg, r
}

// TestExtraUplinkRunBundlesJobInOneQuery is the happy wire shape: a 4-chunk
// job's run rides ONE query — ADDITIONAL record with 4 frames, ACK of the
// run's max seq advances the cursor past all four chunks at once.
func TestExtraUplinkRunBundlesJobInOneQuery(t *testing.T) {
	var captureMu sync.Mutex
	var captures []axchgUplinkCapture
	ip, port := startAxchgUplinkStub(t, func(cap axchgUplinkCapture, _ *dns.Msg) []string {
		captureMu.Lock()
		captures = append(captures, cap)
		captureMu.Unlock()
		return []string{"ACK " + cap.seq, "EMPTY"}
	})
	cfg, r := uplinkUnitCfg(t, ip, port)
	ts := testAxchgSession(t, cfg, "0123456789abcdef")

	var data [][]byte
	for i := 0; i < 4; i++ {
		chunk := make([]byte, 70)
		for j := range chunk {
			chunk[j] = byte('a' + i)
		}
		data = append(data, chunk)
	}
	job := &awriteJob{seqs: []uint64{1, 2, 3, 4}, data: data}

	res, err := agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil)
	if err != nil {
		t.Fatalf("bundled run: %v", err)
	}
	if !res.writeAccepted || res.ackedWriteSeq != 4 || !res.readEmpty {
		t.Fatalf("result=%+v, want accepted ack=4 readEmpty", res)
	}
	if !job.done() || job.cursor != 4 {
		t.Fatalf("cursor=%d, the run's ACK must advance it past all chunks", job.cursor)
	}
	captureMu.Lock()
	defer captureMu.Unlock()
	if len(captures) != 1 {
		t.Fatalf("run of 4 chunks used %d queries, want 1 (C1 uplink)", len(captures))
	}
	c := captures[0]
	if c.seq != "4" {
		t.Fatalf("QNAME seq=%q, want the run's max seq 4", c.seq)
	}
	if len(c.labels) != 0 {
		t.Fatalf("bundled query carried data labels %v in the QNAME", c.labels)
	}
	if len(c.extraTxt) == 0 {
		t.Fatal("bundled query carried no ADDITIONAL TXT record")
	}
	cts, err := gproxy.DecodeExtraUplinkFrames(c.extraTxt)
	if err != nil {
		t.Fatalf("bundle frames: %v", err)
	}
	if len(cts) != 4 {
		t.Fatalf("bundle carried %d frames, want the 4 sealed chunks", len(cts))
	}
	// Prior probe had not run yet; the sunny ACK pins the channel ACTIVE.
	if mode := ts.extraUplinkModeLabel(); mode != "active" {
		t.Fatalf("extra uplink mode=%q after the first bundled ACK, want active", mode)
	}
}

// TestExtraUplinkMalformedAnswerDowngradesSilently drives the whole downgrade
// ladder: a peer that answers the bundle presentation with the historic
// "ERR malformed" (an old gdns2tcp, or a route that stripped the ADDITIONAL
// section) gets the SAME sealed chunks re-sent as classic QNAME labels — one
// chunk per query, byte-identical ciphertexts, no error surface.
func TestExtraUplinkMalformedAnswerDowngradesSilently(t *testing.T) {
	var captureMu sync.Mutex
	var bundledFrames [][]byte
	var classicSealed [][]byte
	ip, port := startAxchgUplinkStub(t, func(cap axchgUplinkCapture, _ *dns.Msg) []string {
		captureMu.Lock()
		defer captureMu.Unlock()
		if len(cap.extraTxt) > 0 {
			cts, err := gproxy.DecodeExtraUplinkFrames(cap.extraTxt)
			if err != nil {
				t.Errorf("captured malformed bundle: %v", err)
				return nil
			}
			bundledFrames = append(bundledFrames, cts...)
			// The old peer's exact answer to a label-less write.
			return []string{"ERR malformed"}
		}
		enc := strings.Join(cap.labels, "")
		ct, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(enc))
		if err != nil {
			t.Errorf("classic label decode: %v", err)
			return nil
		}
		classicSealed = append(classicSealed, ct)
		return []string{"ACK " + cap.seq, "EMPTY"}
	})
	cfg, r := uplinkUnitCfg(t, ip, port)
	ts := testAxchgSession(t, cfg, "0123456789abcdef")

	var data [][]byte
	for i := 0; i < 3; i++ {
		chunk := []byte(strings.Repeat("stream-bytes-", 6) + string(rune('a'+i)))
		data = append(data, chunk)
	}
	job := &awriteJob{seqs: []uint64{1, 2, 3}, data: data}

	// Attempt 1 (probing): the bundled run reaches a peer that cannot take
	// it, and the worker must see the sentinel — not a fatal axchg error.
	if _, err := agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil); err != errExtraUnsupported {
		t.Fatalf("bundled run against an old peer: err=%v, want errExtraUnsupported", err)
	}
	if job.cursor != 0 {
		t.Fatalf("cursor advanced to %d on a rejected run, want 0", job.cursor)
	}
	if ts.extraUplinkEnabled() != true {
		t.Fatal("agentExchangeJob alone must not unilaterally downgrade")
	}

	// Worker semantics: one signal pins the tunnel to classic presentations.
	if !ts.disableExtraUplink() {
		t.Fatal("downgrade must be an observable transition")
	}
	if ts.disableExtraUplink() {
		t.Fatal("downgrade must fire exactly once")
	}

	// Attempt 2+: same job, classic presentation, one chunk per query.
	// Bounded: a stall must fail, never hang the package run.
	for rounds := 0; !job.done(); rounds++ {
		if rounds > 16 {
			t.Fatalf("classic drain did not finish in 16 rounds (cursor=%d/%d)", job.cursor, len(job.seqs))
		}
		if _, err := agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil); err != nil {
			t.Fatalf("classic re-send: %v", err)
		}
	}
	captureMu.Lock()
	defer captureMu.Unlock()
	if len(classicSealed) != 3 {
		t.Fatalf("classic phase used %d queries, want 3 (one chunk each)", len(classicSealed))
	}
	// THE invariant: a silent fallback re-presents the same seqs with the
	// same ciphertext bytes — the two presentations are one write.
	if len(bundledFrames) != 3 {
		t.Fatalf("bundled attempt sealed %d chunks, want 3", len(bundledFrames))
	}
	for i := range classicSealed {
		if string(classicSealed[i]) != string(bundledFrames[i]) {
			t.Fatalf("chunk %d sealed differently across presentations\n  bundle: %x\n  labels: %x", i+1, bundledFrames[i], classicSealed[i])
		}
	}
	if mode := ts.extraUplinkModeLabel(); mode != "off" {
		t.Fatalf("extra uplink mode=%q after the downgrade, want off", mode)
	}
}

// TestExtraUplinkPlanRunBundlesWithinBudget pins the run planner: bundles
// pack against the transport's framed budget, respect the chunk cap and the
// job cursor, and collapse to one classic chunk once the extra channel is
// down — deterministically, so a retry re-sends the same run.
func TestExtraUplinkPlanRunBundlesWithinBudget(t *testing.T) {
	cfg := config{domain: "files.test", pass: "secret"}
	ts := testAxchgSession(t, cfg, "0123456789abcdef")

	// Incompressible chunks: the codec must not shrink them, so the framed
	// sizes the budget sees are (size + seal overhead) per chunk — the pack
	// arithmetic under test stays deterministic.
	mkJob := func(n, size int) *awriteJob {
		rng := rand.New(rand.NewSource(4242))
		job := &awriteJob{}
		for i := 0; i < n; i++ {
			chunk := make([]byte, size)
			rng.Read(chunk)
			job.seqs = append(job.seqs, uint64(i+1))
			job.data = append(job.data, chunk)
		}
		return job
	}

	// Tiny chunks: the whole 8-chunk batch fits one UDP budget (< 900 B).
	small := mkJob(8, 20)
	chunks, bundled := small.planRun(cfg, ts)
	if !bundled || len(chunks) != 8 {
		t.Fatalf("small run: bundled=%v chunks=%d, want one 8-chunk bundle", bundled, len(chunks))
	}
	if size := gproxy.ExtraUplinkFramesSize(chunks); size > gproxy.ExtraUplinkRDBudget(false) {
		t.Fatalf("UDP bundle of %d framed bytes exceeds the 900 B budget", size)
	}
	// Determinism: planing again yields the identical run.
	again, _ := small.planRun(cfg, ts)
	if len(again) != len(chunks) {
		t.Fatal("planner is not deterministic")
	}

	// Big chunks: the budget caps the run below the batch size.
	large := mkJob(8, 300)
	chunks, bundled = large.planRun(cfg, ts)
	if !bundled || len(chunks) < 1 || len(chunks) >= 8 {
		t.Fatalf("large run: bundled=%v chunks=%d, want a partial bundle under the UDP budget", bundled, len(chunks))
	}
	if size := gproxy.ExtraUplinkFramesSize(chunks); size > gproxy.ExtraUplinkRDBudget(false) {
		t.Fatalf("partial bundle of %d framed bytes exceeds the 900 B budget", size)
	}

	// TCP raises the budget to the hard cap: everything still bounded by
	// ExtraUplinkMaxChunks.
	tcpChunks, bundled := large.planRun(config{domain: "files.test", pass: "secret", tcp: true}, ts)
	if !bundled || len(tcpChunks) != 8 {
		t.Fatalf("tcp run: bundled=%v chunks=%d, want all 8", bundled, len(tcpChunks))
	}

	// The cursor cuts the pending run from the front.
	small.cursor = 6
	chunks, bundled = small.planRun(cfg, ts)
	if !bundled || len(chunks) != 2 {
		t.Fatalf("cursor run: bundled=%v chunks=%d, want the 2 unacked chunks", bundled, len(chunks))
	}

	// Down tunnel: one classic chunk, whatever the budget says.
	ts.disableExtraUplink()
	chunks, bundled = large.planRun(cfg, ts)
	if bundled || len(chunks) != 1 {
		t.Fatalf("downgraded run: bundled=%v chunks=%d, want one classic chunk", bundled, len(chunks))
	}
}
