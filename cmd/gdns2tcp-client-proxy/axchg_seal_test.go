package main

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// axchgWriteContent digs the per-seq write ciphertext out of an axchg query
// in whichever presentation it used (C1): base32 labels in the QNAME —
// cid . seq . [data...] . [x-tcp] . [r-...] . [a-...] . nonce . smac . axchg .
// <domain> — or the framed bundle in the ADDITIONAL TXT record. What is
// returned is exactly the bytes a passive observer sees sealed under
// (DirClientToServer, seq).
func axchgWriteContent(t *testing.T, qname string, extra []dns.RR) (seq string, data []string) {
	t.Helper()
	labels := strings.Split(strings.TrimSuffix(qname, "."), ".")
	axchgIdx := -1
	for i, l := range labels {
		if l == "axchg" && i >= 3 {
			axchgIdx = i
		}
	}
	if axchgIdx < 3 {
		t.Fatalf("no axchg command label in %q", qname)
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
	if data = labels[2:end]; len(data) > 0 {
		return labels[1], data
	}
	// Bundle presentation: the framed chunk stream rides the ADDITIONAL
	// record; the QNAME carries only the bundle's highest sequence number.
	for _, rr := range extra {
		if txt, ok := rr.(*dns.TXT); ok {
			data = append(data, txt.Txt...)
		}
	}
	return labels[1], data
}

// TestAxchgWriteChunkSealedExactlyOncePerSeq pins the AEAD nonce-reuse
// invariant (BUG-6): a write chunk is sealed ONCE per sequence number and
// every retransmission re-sends those exact ciphertext bytes. The seal nonce
// is (direction, seq) — deterministic by design so retries stay idempotent —
// which means re-encoding the same seq under a different codec state and
// resealing is a nonce reuse: AES-GCM forgery + plaintext XOR for an on-path
// observer. A codec state change in the middle of a retry window is real:
// the adict handshake installs the stream codec asynchronously
// (ts.codec.Store / SetStreamEmission) while workers retry in flight.
//
// The test drives the real agent hot path with a genuine retry — the first
// answer is lost, so the very same run is re-sent — and flips the codec
// between the attempts, then requires both wire presentations to be
// byte-identical.
func TestAxchgWriteChunkSealedExactlyOncePerSeq(t *testing.T) {
	// The adict/A5 stream codec only emits dictionary frames while the
	// process-wide dictionary gate is on (it is on for -zstd-dict agents,
	// and the real mid-retry divergence needs both that gate and the stream
	// emission flip below).
	prevDict := gproxy.DictionaryCompressionEnabled()
	gproxy.EnableDictionaryCompression(true)
	t.Cleanup(func() { gproxy.EnableDictionaryCompression(prevDict) })

	var captured [][]string
	var seqs []string
	var answerGate atomic.Bool
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{UDPSize: 8192, PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		if len(request.Question) == 0 {
			return
		}
		seq, data := axchgWriteContent(t, request.Question[0].Name, request.Extra)
		seqs = append(seqs, seq)
		captured = append(captured, data)
		if !answerGate.Load() {
			return // swallowed: the retry below must re-present the same run
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		response.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"ACK " + seq}}}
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
	cfg := config{
		domain:         "files.test",
		pass:           "secret",
		dnsServer:      "127.0.0.1",
		dnsPort:        strconv.Itoa(addr.Port),
		retries:        1,
		queryScheduler: newFairQueryScheduler(2),
	}
	r := newTxtResolver(cfg)
	defer r.close()
	// 50 ms is below hedgeMinDelay (120 ms), which pins queryUnhedged and
	// makes the round-trip count deterministic: exactly one exchange per
	// attempt, no speculative duplicates to disambiguate.
	r.timeout = 50 * time.Millisecond

	ts := testAxchgSession(t, cfg, "0123456789abcdef")
	// A realistic awrite chunk (fits the ~85 B QNAME payload budget) built
	// from stream-repetitive content, plus a sample to train the per-stream
	// dictionary on exactly like the adict (A5) path does.
	dictSample := bytes.Repeat([]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "), 300)
	writeData := bytes.Repeat([]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "), 2)

	// Attempt 1 — the worker's transport-patience loop retries this SAME
	// job after the swallowed answer; that seam is what this test drives.
	job := &awriteJob{seqs: []uint64{7}, data: [][]byte{writeData}}
	res, err := agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil)
	if err == nil {
		t.Fatalf("attempt 1 must fail (answer swallowed), got %+v", res)
	}

	// Mid-retry codec flip: the adict handshake arms a stream-dictionary
	// codec whose Encode emits different bytes (0x03 frames) for the same
	// input.
	dict := gproxy.BuildStreamDict(dictSample)
	if dict == nil {
		t.Fatal("expected a stream dictionary for the sample")
	}
	flipped, err := gproxy.NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	flipped.SetStreamEmission(true)
	answerGate.Store(true)
	nowEnc := flipped.Encode(writeData)
	sharedEnc := ts.compressor.Encode(writeData)
	if bytes.Equal(nowEnc, sharedEnc) {
		t.Fatalf("test setup: codec flip did not change Encode output (%x)", nowEnc)
	}
	ts.codec.Store(flipped)

	// Attempt 2: same job, same seqs, same plaintext bytes.
	if _, err := agentExchangeJob(cfg, r, ts, "0123456789abcdef", job, protocol.AuthDomain(cfg.domain), nil); err != nil {
		t.Fatalf("attempt 2: %v", err)
	}

	if len(captured) != 2 {
		t.Fatalf("want exactly 2 captured queries (one per attempt), got %d", len(captured))
	}
	for i, seq := range seqs {
		if seq != "7" {
			t.Fatalf("attempt %d must submit seq=7, got %q", i+1, seq)
		}
	}
	if len(captured[0]) == 0 {
		t.Fatal("query carried no write ciphertext")
	}
	// The invariant: ONE distinct ciphertext per (dir,seq) across every
	// presentation this run ever put on the wire.
	var distinct []string
	for _, data := range captured {
		joined := strings.Join(data, "\x00")
		if !containsString(distinct, joined) {
			distinct = append(distinct, joined)
		}
	}
	if len(distinct) != 1 {
		t.Fatalf("BUG-6 (AEAD nonce reuse): same (dir,seq=7) sealed twice with different ciphertexts:\n  attempt1=%v\n  attempt2=%v",
			captured[0], captured[1])
	}
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
