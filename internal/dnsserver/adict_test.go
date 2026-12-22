package dnsserver

import (
	"bytes"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gdns2tcp/internal/dnshelpers"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// adictArgs seals dict[off:end] like the agent's shipStreamDict does and
// returns the handler payload:
// wireID . nonce . total . offset . fp . data... . smac.
func adictArgs(rc *reverseConn, wireID string, dict []byte, off, end int, nonce uint64) []string {
	return adictArgsFP(rc, wireID, dict, off, end, nonce, gproxy.AdictFPLabel(dict))
}

// adictArgsFP is adictArgs with an explicit fingerprint label — used to
// forge the awkward cases (foreign content announcing another ship's fp).
func adictArgsFP(rc *reverseConn, wireID string, dict []byte, off, end int, nonce uint64, fpLabel string) []string {
	ct := gproxy.SealChunkTo(nil, rc.aead, gproxy.DirClientToServer, nonce, dict[off:end])
	args := []string{
		wireID,
		strconv.FormatUint(nonce, 16),
		strconv.FormatUint(uint64(len(dict)), 16),
		strconv.FormatUint(uint64(off), 16),
		fpLabel,
	}
	args = append(args, dnshelpers.B32LowerNoPad.EncodeToString(ct))
	args = append(args, protocol.SessionMAC(rc.sessionKey, "adict", nonce))
	return args
}

// schemaWarmup builds schema-stationary JSON lines (the A5 content class)
// filling gproxy.StreamDictWarmup bytes; schemaLine is one more line of the
// same shape, used as a realistic post-adaptation chunk.
func schemaLine(i int) []byte {
	return []byte(fmt.Sprintf(`{"id":"%016x","seq":%d,"status":"ok","session":"alive","payload":"chunk-%d","host":"files.melforze.ru","ts":"2026-11-28T19:00:00Z"}`, uint64(i)*2654435761, i, i%97))
}

func schemaWarmup() []byte {
	warmup := make([]byte, 0, gproxy.StreamDictWarmup)
	for i := 0; len(warmup) < gproxy.StreamDictWarmup; i++ {
		warmup = append(warmup, schemaLine(i)...)
		warmup = append(warmup, '\n')
	}
	return warmup
}

// TestAdictAssemblyAndCodecSwap covers the A5 server side: chunked
// dictionary reassembly (idempotent under replay), MAC binding, bounds,
// the codec swap to 0x03 decoding, and the teardown-race contract on
// unknown tunnels.
func TestAdictAssemblyAndCodecSwap(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	op, peer := net.Pipe()
	defer op.Close()
	defer peer.Close()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatalf("enqueueOpen: %v", err)
	}

	dict := gproxy.BuildStreamDict(schemaWarmup())
	if len(dict) == 0 {
		t.Fatal("no dict from warmup")
	}
	const frag = 128
	nonce := uint64(0)
	for off := 0; off < len(dict); off += frag {
		end := off + frag
		if end > len(dict) {
			end = len(dict)
		}
		nonce++
		got := s.proxyAgentDict(adictArgs(rc, cid, dict, off, end, nonce), now)
		want := "OK"
		if end == len(dict) {
			// The completing fragment confirms the INSTALL with the
			// fingerprint of the assembled bytes, strictly after the codec
			// swap — the agent arms 0x03 on exactly this reply.
			want = "DONE " + gproxy.AdictFPLabel(dict)
		}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("adict fragment off=%d reply=%v, want %q", off, got, want)
		}
	}
	if !rc.dictDone {
		t.Fatal("dict not marked done after the last fragment")
	}

	// The swapped codec must decode frames encoded with the SAME dictionary
	// from a peer codec (the agent builds an identical one), and only once
	// the peer opens emission does 0x03 appear on the wire.
	peerCodec, err := gproxy.NewCompressorWithDict(dict)
	if err != nil {
		t.Fatal(err)
	}
	peerCodec.SetStreamEmission(true)
	gproxy.EnableDictionaryCompression(true)
	defer gproxy.EnableDictionaryCompression(false)
	payload := schemaLine(900001)
	frame := peerCodec.Encode(payload)
	if frame[0] != 0x03 {
		t.Fatalf("peer frame flag=%#x, want 0x03 with dict emission open", frame[0])
	}
	got, err := rc.codec.Load().Decode(frame)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("swapped codec decode: err=%v equal=%v", err, bytes.Equal(got, payload))
	}

	// Replay of a captured fragment is byte-idempotent and re-answers the
	// fingerprinted install confirmation (dictDone absorbs it).
	replay := s.proxyAgentDict(adictArgs(rc, cid, dict, 0, frag, 1), now)
	if len(replay) != 1 || replay[0] != "DONE "+gproxy.AdictFPLabel(dict) {
		t.Fatalf("replayed fragment reply=%v, want DONE <fp>", replay)
	}

	// A forged MAC is rejected even with a well-formed fragment.
	forged := adictArgs(rc, cid, dict, 0, frag, 2)
	forged[len(forged)-1] = protocol.SessionMAC(rc.sessionKey, "adict", 999)
	if got := s.proxyAgentDict(forged, now); len(got) != 1 || got[0] != proxyAuthFailResponse {
		t.Fatalf("forged MAC reply=%v, want %q", got, proxyAuthFailResponse)
	}

	// Bounds: total beyond the server cap, and an offset past total.
	over := adictArgs(rc, cid, dict, 0, frag, 3)
	over[2] = strconv.FormatUint(gproxy.StreamDictMaxBytes+1, 16)
	if got := s.proxyAgentDict(over, now); len(got) != 1 || got[0] != "ERR bad total" {
		t.Fatalf("oversize total reply=%v, want ERR bad total", got)
	}
	bad := adictArgs(rc, cid, dict, 0, frag, 4)
	bad[3] = strconv.FormatUint(uint64(len(dict)), 16)
	if got := s.proxyAgentDict(bad, now); len(got) != 1 || got[0] != "ERR bad offset" {
		t.Fatalf("out-of-range offset reply=%v, want ERR bad offset", got)
	}

	// Unknown tunnel answers GONE (teardown-race contract): the agent sees
	// a non-OK policy answer and keeps the shared codec instead of arming
	// against a decoder that never installed anything.
	unknown := adictArgs(rc, "0123456789abcdef", dict, 0, frag, 5)
	if got := s.proxyAgentDict(unknown, now); len(got) != 1 || got[0] != "GONE" {
		t.Fatalf("unknown tunnel reply=%v, want GONE", got)
	}

	// Slot addressing works like every other data-plane command.
	s.reverse.mu.Lock()
	slot := s.reverse.allocSlotLocked(rc)
	s.reverse.mu.Unlock()
	if !gproxy.ValidWireSlot(slot) {
		t.Fatalf("allocSlotLocked returned %q", slot)
	}
	via := s.proxyAgentDict(adictArgs(rc, slot, dict, 0, frag, 6), now)
	if len(via) != 1 || via[0] != "DONE "+gproxy.AdictFPLabel(dict) {
		t.Fatalf("slot-addressed adict reply=%v, want DONE <fp>", via)
	}

	// Teardown drops the slot and answers GONE to late dict fragments.
	s.reverseCloseConn(cid, rc, "test teardown")
	if strings.Join(s.proxyAgentDict(adictArgs(rc, slot, dict, 0, frag, 7), now), "") != "GONE" {
		t.Fatal("post-teardown adict must be a GONE no-op")
	}
}

// TestAdictForeignFingerprintMixRejected is the wave6 regression trap for
// the live-rig root cause (server installed a dictionary that never existed
// on the agent, fp mismatch, then a burst of "CRC check failed" 0x03
// frames). Two layers must make that impossible to hit silently:
//
//  1. per-fragment ownership key: a fragment announcing another
//     dictionary's fingerprint is refused BEFORE it contributes a single
//     byte — including when it lands on UNCOVERED offsets (the mix that
//     never overwrites a byte, invisible to the write-once invariant);
//  2. assembled fingerprint: foreign CONTENT carrying the right label gets
//     past layer 1 but the completed buffer fingerprints differently than
//     announced, and the install is refused.
func TestAdictForeignFingerprintMixRejected(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	dictA := bytes.Repeat([]byte("alpha-dictionary-content-0123456789"), 64) // 2048B
	dictB := bytes.Repeat([]byte("BRAVO-dictionary-content-9876543210"), 64) // 2048B
	const frag = 128

	t.Run("layer1 foreign fragment rejected", func(t *testing.T) {
		op, peer := net.Pipe()
		defer op.Close()
		defer peer.Close()
		cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
		if err != nil {
			t.Fatalf("enqueueOpen: %v", err)
		}
		nonce := uint64(0)
		// Half of A's fragments land cleanly.
		for off := 0; off < len(dictA)/2; off += frag {
			nonce++
			if got := s.proxyAgentDict(adictArgs(rc, cid, dictA, off, off+frag, nonce), now); got[0] != "OK" {
				t.Fatalf("A fragment off=%d reply=%v, want OK", off, got)
			}
		}
		// A B-fragment onto a UNCOVERED range: no byte would be overwritten
		// (the wave5 blind spot) — the fingerprint key must still refuse it.
		nonce++
		if got := s.proxyAgentDict(adictArgs(rc, cid, dictB, len(dictB)/2, len(dictB)/2+frag, nonce), now); got[0] != "ERR dict" {
			t.Fatalf("foreign fragment reply=%v, want ERR dict", got)
		}
		// A's own fragments finish the assembly and confirm the install
		// with A's fingerprint.
		for off := len(dictA) / 2; off < len(dictA); off += frag {
			nonce++
			end := off + frag
			if end > len(dictA) {
				end = len(dictA)
			}
			want := "OK"
			if end == len(dictA) {
				want = "DONE " + gproxy.AdictFPLabel(dictA)
			}
			if got := s.proxyAgentDict(adictArgs(rc, cid, dictA, off, end, nonce), now); got[0] != want {
				t.Fatalf("A fragment off=%d reply=%v, want %q", off, got, want)
			}
		}
		// A late foreign duplicate after install is refused; the DONE is
		// only ever re-answered for A's own fingerprint.
		nonce++
		if got := s.proxyAgentDict(adictArgs(rc, cid, dictB, 0, frag, nonce), now); got[0] != "ERR dict" {
			t.Fatalf("post-install foreign duplicate reply=%v, want ERR dict", got)
		}
	})

	t.Run("layer2 hybrid content refused at install", func(t *testing.T) {
		op, peer := net.Pipe()
		defer op.Close()
		defer peer.Close()
		cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
		if err != nil {
			t.Fatalf("enqueueOpen: %v", err)
		}
		// Forged ship: half of A's content, half of B's, every fragment
		// announcing A's fingerprint (a corrupted or confused sender).
		fpA := gproxy.AdictFPLabel(dictA)
		nonce := uint64(0)
		for off := 0; off < len(dictA); off += frag {
			nonce++
			end := off + frag
			if end > len(dictA) {
				end = len(dictA)
			}
			src := dictA
			if off >= len(dictA)/2 {
				src = dictB
			}
			got := s.proxyAgentDict(adictArgsFP(rc, cid, src, off, end, nonce, fpA), now)
			if end == len(dictA) {
				if got[0] != "ERR dict" {
					t.Fatalf("hybrid completion reply=%v, want ERR dict (install refused)", got)
				}
			} else if got[0] != "OK" {
				t.Fatalf("hybrid fragment off=%d reply=%v, want OK", off, got)
			}
		}
		if rc.dictDone {
			t.Fatal("hybrid dictionary was INSTALLED despite the assembled fingerprint mismatch")
		}
	})
}

// TestAdictPooledBufferReclaim is the wave7 regression trap for the aliasing
// root cause behind the wave6 "assembled fp != announced fp" hybrids: the
// adict handler opens the AEAD plaintext INTO a pooled scratch slice, and
// dictBuf keeps those bytes alive across many queries. If the scratch
// returns to the pool before the fragments leave it (the pre-wave7 early
// PutBuf), a concurrent handler's GetBuf legitimately scribbles over the
// dictionary mid-ship: coverage map says covered, no byte-overbyte lconflict
// can ever fire (the stray bytes arrive via an aliased buffer, not via
// reassembly), and the crc opens nothing either — the hybrid is invisible
// until downstream meets "CRC check failed". The churner below stands in
// for the 512-worker load: every freed scratch is immediately overwritten
// with 0xAA, so any live alias shows up as a fingerprint mismatch at
// install.
func TestAdictPooledBufferReclaim(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	dictA := bytes.Repeat([]byte("alpha-dictionary-content-0123456789"), 64) // 2048B
	dictB := bytes.Repeat([]byte("BRAVO-dictionary-content-9876543210"), 64) // 2048B
	const frag = 128

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// Sweep every plausible scratch class (the fragment plaintext
			// of a 128B fragment is ~80B — the class that matters most).
			p := gproxy.GetBuf(64 + (i%32)*64)
			for k := range *p {
				(*p)[k] = 0xAA
			}
			gproxy.PutBuf(p)
		}
	}()
	defer func() { close(stop); wg.Wait() }()

	// Two concurrent ships shuffled together (B's fragments interleaved
	// into A's within every batch): each dictBuf spans many handler calls,
	// with the churner reclaiming every released scratch in between.
	type fragJob struct {
		cid  string
		rc   *reverseConn
		dict []byte
		off  int
	}
	opA, peerA := net.Pipe()
	defer opA.Close()
	defer peerA.Close()
	opB, peerB := net.Pipe()
	defer opB.Close()
	defer peerB.Close()
	cidA, rcA, err := s.reverseEnqueueOpen("127.0.0.1:1", opA)
	if err != nil {
		t.Fatalf("enqueueOpen A: %v", err)
	}
	cidB, rcB, err := s.reverseEnqueueOpen("127.0.0.1:2", opB)
	if err != nil {
		t.Fatalf("enqueueOpen B: %v", err)
	}
	// Lock keeper: rc.mu is the per-tunnel mutex the handler takes RIGHT
	// after releasing the scratch — when any concurrent request holds it,
	// the handler parks in a futex wait WITH THE WINDOW WIDE OPEN, and the
	// churner's reclaim can scribble the dictionary-in-progress meanwhile.
	for _, rcg := range []*reverseConn{rcA, rcB} {
		wg.Add(1)
		go func(rcg *reverseConn) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rcg.mu.Lock()
				runtime.Gosched()
				rcg.mu.Unlock()
			}
		}(rcg)
	}
	var jobs []fragJob
	for off := 0; off < len(dictA); off += frag {
		jobs = append(jobs, fragJob{cidA, rcA, dictA, off}, fragJob{cidB, rcB, dictB, off})
	}
	// Deterministic de-ordering: interleave + reverse within pairs.
	for i := 0; i < len(jobs)/2; i++ {
		jobs[2*i], jobs[2*i+1] = jobs[2*i+1], jobs[2*i]
	}
	nonce := uint64(0)
	dones := map[string]int{}
	for _, j := range jobs {
		nonce++
		end := j.off + frag
		if end > len(j.dict) {
			end = len(j.dict)
		}
		got := s.proxyAgentDict(adictArgs(j.rc, j.cid, j.dict, j.off, end, nonce), now)
		if end == len(j.dict) {
			if got[0] != "DONE "+gproxy.AdictFPLabel(j.dict) {
				t.Fatalf("cid=%s off=%d completion reply=%v, want DONE <own fp>: reassembly mixed pool bytes into the dict", j.cid, j.off, got)
			}
			dones[j.cid]++
		} else if got[0] != "OK" && got[0] != "DONE "+gproxy.AdictFPLabel(j.dict) {
			t.Fatalf("cid=%s off=%d reply=%v, want OK", j.cid, j.off, got)
		}
	}
	for _, c := range []string{cidA, cidB} {
		if dones[c] != 1 {
			t.Fatalf("cid=%s done count %d, want exactly 1", c, dones[c])
		}
	}
}

// TestAdictSlotCloseLeavesNoMonument covers the reopen-resurrection path: a
// v4/v5 aclose addresses the tunnel by its compact WIRE SLOT, so
// removeConnLocked must sweep EVERY registry key pointing at that
// reverseConn — not just the addressed one. If the full 16-hex cid key
// outlives the close, a later query (a aopen retransmit for the same cid, or
// any late adict fragment) finds the DEAD rc and its dictDone/dictFP state
// answers as if the tunnel still lived: the agent arms 0x03 against a
// decoder that never received THIS stream's dictionary. This is exactly the
// live shape that made 60 agent-side "armed" pair with only 42 server-side
// "adict dict installed" stamps.
func TestAdictSlotCloseLeavesNoMonument(t *testing.T) {
	s := proxyTestServer(t)
	now := time.Now().UTC()
	op, peer := net.Pipe()
	defer op.Close()
	defer peer.Close()
	cid, rc, err := s.reverseEnqueueOpen("127.0.0.1:80", op)
	if err != nil {
		t.Fatalf("enqueueOpen: %v", err)
	}
	pollID := "0123456789abcdef"
	rc.mu.Lock()
	rc.leaseID = pollID
	rc.leaseExpires = now.Add(time.Minute)
	rc.leaseModern = true
	rc.mu.Unlock()
	type aArgs func(command string, payload ...string) []string
	_ = aArgs(nil)

	// aopen hands out a compact wire slot — the label the agent will use
	// for every later command, including aclose.
	slot := ""
	{
		ts := protocol.CurrentTimestamp(now)
		token := protocol.AuthToken(testSecret, testDomain, "aopen", ts,
			[]string{cid, pollID, "ok", "v4"})
		got := s.proxyAgentOpen(append([]string{cid, pollID, "ok", "v4"}, ts, token), now)
		if len(got) != 1 || !strings.HasPrefix(got[0], "OK ") {
			t.Fatalf("aopen reply=%v, want \"OK <slot>\"", got)
		}
		slot = strings.TrimPrefix(got[0], "OK ")
	}

	// Complete a dictionary install on this tunnel (fresh stream: dict A).
	dictA := bytes.Repeat([]byte("alpha-dictionary-content-0123456789"), 64)
	const frag = 128
	nonce := uint64(0)
	for off := 0; off < len(dictA); off += frag {
		nonce++
		end := off + frag
		if end > len(dictA) {
			end = len(dictA)
		}
		want := "OK"
		if end == len(dictA) {
			want = "DONE " + gproxy.AdictFPLabel(dictA)
		}
		if got := s.proxyAgentDict(adictArgs(rc, slot, dictA, off, end, nonce), now); got[0] != want {
			t.Fatalf("dictA fragment off=%d reply=%v, want %q", off, got, want)
		}
	}

	// The agent tears the tunnel down BY SLOT (v4/v5 aclose contract).
	s.reverseCloseConn(slot, rc, "agent close")

	// Neither registry key may outlive the close — the full cid included.
	s.reverse.mu.Lock()
	leaked := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if leaked != nil {
		t.Fatalf("close by slot leaked the full-cid registry key (monument reachable under %q): a stale dictDone would echo DONE to a foreign stream", cid)
	}

	// A late adict fragment (arrival retransmit after teardown) must see
	// GONE, never a stale DONE echo — the agent would otherwise arm 0x03
	// against an encoder whose decoder never installed this dictionary.
	if got := s.proxyAgentDict(adictArgs(rc, cid, bytes.Repeat([]byte("new-"), 512), 0, frag, nonce+1), now); got[0] != "GONE" {
		t.Fatalf("post-teardown adict to the cid=%v, want GONE", got)
	}
}
