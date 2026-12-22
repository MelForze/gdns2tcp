package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"

	"github.com/miekg/dns"
)

func TestAdaptiveUDPRecoversSameNonceCiphertext(t *testing.T) {
	for _, tc := range []bool{false, true} {
		t.Run(fmt.Sprint("TC=", tc), func(t *testing.T) {
			const cid = "0123456789abcdef"
			plain := make([]byte, 5000)
			rand.Read(plain)
			aead, _ := gproxy.SessionAEAD("secret", cid)
			compressor, _ := gproxy.GetCompressor()
			payload := base64.StdEncoding.EncodeToString(gproxy.SealChunk(aead, gproxy.DirServerToClient, 1, compressor.Encode(plain)))
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			var nonce atomic.Value
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				calls.Add(1)
				labels := strings.Split(q.Question[0].Name, ".")
				n := labels[len(labels)-6]
				if first := nonce.Load(); first != nil && first.(string) != n {
					t.Errorf("retry changed nonce %s -> %s", first, n)
				} else {
					nonce.Store(n)
				}
				budget := len(payload)
				offset := 0
				for _, label := range labels {
					if strings.HasPrefix(label, "r-") {
						f := strings.Split(label, "-")
						v, _ := strconv.ParseInt(f[1], 16, 32)
						budget = int(v)
						v, _ = strconv.ParseInt(f[2], 16, 32)
						offset = int(v)
					}
				}
				response := new(dns.Msg)
				response.SetReply(q)
				if budget > 512 {
					if !tc {
						return
					}
					response.Truncated = true
				} else {
					part := payload[offset:min(offset+budget, len(payload))]
					segs := []string{"ACK 0", fmt.Sprintf("PART 1 %x %x", offset, len(payload))}
					segs = append(segs, codec.ChunkString(part, 255)...)
					response.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: segs}}
				}
				w.WriteMsg(response)
			})
			server := &dns.Server{UDPSize: 8192, PacketConn: pc, Handler: handler}
			go server.ActivateAndServe()
			defer server.Shutdown()
			addr := pc.LocalAddr().(*net.UDPAddr)
			mode := &atomic.Int32{}
			mode.Store(agentProtocolV3)
			cfg := config{domain: "files.test", dnsServer: "127.0.0.1", dnsPort: strconv.Itoa(addr.Port), pass: "secret", retries: 3, protocolMode: mode, udpOnly: true}
			resolver := newTxtResolver(cfg)
			defer resolver.close()
			resolver.timeout = 20 * time.Millisecond
			ts := &tunnelSession{aead: aead, sessionKey: protocol.DeriveSessionKey("secret", cid), compressor: compressor}
			result, err := agentExchange(cfg, resolver, ts, cid, 0, nil, protocol.AuthDomain(cfg.domain), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(result.readData, plain) || result.readSeq != 1 {
				t.Fatal("reassembled bytes/sequence differ")
			}
			if calls.Load() > 80 {
				t.Fatalf("unbounded requests=%d", calls.Load())
			}
			if ts.nonce.Load() != 1 {
				t.Fatal("retry advanced nonce")
			}
		})
	}
}

func TestUDPOnlyCandidateNeverTriesTCP(t *testing.T) {
	var tcp atomic.Int32
	backend := dnsDiscoveryBackend{exchange: func(_ context.Context, network, _ string, q *dns.Msg) (*dns.Msg, error) {
		if network == "tcp" {
			tcp.Add(1)
		}
		r := new(dns.Msg)
		r.SetReply(q)
		r.Truncated = true
		return r, nil
	}}
	_, err := validateAuthoritativeCandidate(context.Background(), backend, config{domain: "files.test", udpOnly: true}, "127.0.0.1")
	if err == nil || tcp.Load() != 0 {
		t.Fatalf("err=%v TCP attempts=%d", err, tcp.Load())
	}
}

func TestCapabilityTimeoutDoesNotDowngrade(t *testing.T) {
	var legacy atomic.Int32
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		if strings.Contains(name, ".v5.") || strings.Contains(name, ".v4.") || strings.Contains(name, ".v3.") {
			return "", false
		}
		legacy.Add(1)
		return "EMPTY", true
	})
	mode := &atomic.Int32{}
	cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode}
	r := newTxtResolver(cfg)
	defer r.close()
	r.timeout = 10 * time.Millisecond
	_, _, _, _, err := agentPollVersioned(cfg, r)
	if err == nil || mode.Load() != agentProtocolUnknown || legacy.Load() != 0 {
		t.Fatalf("err=%v mode=%d legacy=%d", err, mode.Load(), legacy.Load())
	}
}

func TestAgentPollV2Compatibility(t *testing.T) {
	var v5, v4, v3, v2 atomic.Int32
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		if strings.Contains(name, ".v5.") {
			// Pre-A5 servers reject the unknown marker exactly like the
			// real handler: explicit "ERR malformed", never a silent answer.
			v5.Add(1)
			return "ERR malformed", true
		}
		if strings.Contains(name, ".v4.") {
			v4.Add(1)
			return "ERR malformed", true
		}
		if strings.Contains(name, ".v3.") {
			v3.Add(1)
			return "ERR malformed", true
		}
		if strings.Contains(name, ".v2.") {
			v2.Add(1)
			return "EMPTY", true
		}
		t.Error("unexpected legacy fallback")
		return "ERR malformed", true
	})
	mode := &atomic.Int32{}
	cfg := config{domain: "files.test", pass: "secret", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode}
	r := newTxtResolver(cfg)
	defer r.close()
	for i := 0; i < 2; i++ {
		_, _, _, modern, err := agentPollVersioned(cfg, r)
		if err != nil || !modern {
			t.Fatalf("modern=%v err=%v", modern, err)
		}
	}
	if mode.Load() != agentProtocolV2 || v5.Load() != 1 || v4.Load() != 1 || v3.Load() != 1 || v2.Load() != 2 {
		t.Fatalf("mode=%d v5=%d v4=%d v3 probes=%d v2=%d", mode.Load(), v5.Load(), v4.Load(), v3.Load(), v2.Load())
	}
}

func TestAttemptReleasesSlotDuringRetryBackoff(t *testing.T) {
	first := make(chan struct{}, 1)
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		if strings.HasPrefix(name, "1111111111111111.") {
			select {
			case first <- struct{}{}:
			default:
			}
			return "", false
		}
		return "ACK 0", true
	})
	cfg := config{domain: "files.test", dnsServer: ip, dnsPort: port, retries: 3, queryScheduler: newFairQueryScheduler(1)}
	r := newTxtResolver(cfg)
	defer r.close()
	r.timeout = 20 * time.Millisecond
	cancel := make(chan struct{})
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		agentExchange(cfg, r, &tunnelSession{}, "1111111111111111", 0, nil, protocol.AuthDomain(cfg.domain), cancel)
	}()
	<-first
	time.Sleep(40 * time.Millisecond)
	started := time.Now()
	_, err := agentExchange(cfg, r, &tunnelSession{}, "2222222222222222", 0, nil, protocol.AuthDomain(cfg.domain), nil)
	close(cancel)
	<-slowDone
	if err != nil || time.Since(started) > 100*time.Millisecond {
		t.Fatalf("healthy cid blocked by retry: duration=%v err=%v", time.Since(started), err)
	}
}

func TestCancelledUDPAttemptReleasesPendingIDAndSlot(t *testing.T) {
	seen := make(chan struct{}, 1)
	ip, port := startProxyTXTStub(t, func(string) (string, bool) { seen <- struct{}{}; return "", false })
	cfg := config{domain: "files.test", dnsServer: ip, dnsPort: port, retries: 3, queryScheduler: newFairQueryScheduler(1)}
	r := newTxtResolver(cfg)
	defer r.close()
	cancel := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := agentExchange(cfg, r, &tunnelSession{}, "1111111111111111", 0, nil, protocol.AuthDomain(cfg.domain), cancel)
		result <- err
	}()
	<-seen
	close(cancel)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("DNS attempt did not cancel")
	}
	for _, entry := range r.pool.conns {
		entry.mu.Lock()
		n := len(entry.pending)
		entry.mu.Unlock()
		if n != 0 {
			t.Fatal("cancelled DNS ID retained")
		}
	}
	cfg.queryScheduler.mu.Lock()
	active := cfg.queryScheduler.active
	cfg.queryScheduler.mu.Unlock()
	if active != 0 {
		t.Fatal("cancelled slot retained")
	}
}

// A UDP-only forwarding path drops (or truncates) actual oversized DNS wire
// replies. The real server and agent must finish the full SOCKS byte stream.
func TestSOCKSStreamThroughCappedUDPWithoutTCP(t *testing.T) {
	for _, tc := range []bool{false, true} {
		t.Run(fmt.Sprint("TC=", tc), func(t *testing.T) {
			ip, port, socks, secret := startEmbeddedServer(t)
			target := echoUpstream(t)
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var capped atomic.Int32
			forward := &dns.Server{UDPSize: 8192, PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				client := dns.Client{Net: "udp", Timeout: time.Second, UDPSize: 8192}
				resp, _, err := client.Exchange(q, net.JoinHostPort(ip, port))
				if err != nil {
					return
				}
				wire, _ := resp.Pack()
				if len(wire) > 1232 {
					capped.Add(1)
					if !tc {
						return
					}
					resp = new(dns.Msg)
					resp.SetReply(q)
					resp.Truncated = true
				}
				w.WriteMsg(resp)
			})}
			go forward.ActivateAndServe()
			t.Cleanup(func() { forward.Shutdown() })
			proxyAddr := pc.LocalAddr().(*net.UDPAddr)
			cfg := config{domain: "files.test", pass: secret, dnsServer: "127.0.0.1", dnsPort: strconv.Itoa(proxyAddr.Port), udpOnly: true, retries: 3, pollMin: time.Millisecond, pollMax: 10 * time.Millisecond, targetTimeout: time.Second, protocolMode: &atomic.Int32{}, queryScheduler: newFairQueryScheduler(8), dnsPathKnown: true}
			r := newTxtResolver(cfg)
			r.timeout = 120 * time.Millisecond
			a := &testAgent{cfg: cfg, resolver: r, stop: make(chan struct{})}
			a.wg.Add(1)
			go a.pollLoop()
			t.Cleanup(func() { a.stopAndWait(t) })
			op := socks5Connect(t, socks, secret, target)
			defer op.Close()
			op.SetDeadline(time.Now().Add(25 * time.Second))
			payload := make([]byte, 32000)
			rand.Read(payload)
			writeDone := make(chan error, 1)
			go func() { _, err := op.Write(payload); writeDone <- err }()
			got := make([]byte, len(payload))
			_, err = io.ReadFull(op, got)
			if err != nil {
				t.Fatalf("full stream: %v (capped replies %d)", err, capped.Load())
			}
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, got) {
				t.Fatal("SOCKS stream changed bytes")
			}
			if capped.Load() == 0 {
				t.Fatal("test did not exercise response cap")
			}
			if r.useTCP {
				t.Fatal("agent switched to TCP")
			}
		})
	}
}

func TestUDPOnlyDelegationDoesNotFallbackToTCP(t *testing.T) {
	var tcp atomic.Int32
	backend := dnsDiscoveryBackend{exchange: func(_ context.Context, network, _ string, q *dns.Msg) (*dns.Msg, error) {
		if network == "tcp" {
			tcp.Add(1)
		}
		r := new(dns.Msg)
		r.SetReply(q)
		r.Truncated = true
		return r, nil
	}}
	_, err := queryDelegationPolicy(context.Background(), backend, "127.0.0.1", "files.test", true)
	if err == nil || tcp.Load() != 0 {
		t.Fatalf("err=%v TCP attempts=%d", err, tcp.Load())
	}
}

func TestAdaptiveBudgetLeavesRoomForFirstAndContinuationQNAME(t *testing.T) {
	mode := &atomic.Int32{}
	mode.Store(agentProtocolV3)
	cfg := config{domain: strings.Repeat("x", 60) + ".example.test", protocolMode: mode}
	raw := cfg.maxWritePlaintextBytes(8, 10, 8)
	args := []string{"0123456789abcdef", "ffffffff"}
	args = append(args, codec.ChunkString(b32.EncodeToString(make([]byte, raw+16)), 63)...)
	args = append(args, "r-1c00-0", "a-ffffffff", "ffffffff", "abcdefg")
	name := protocol.JoinNameFast(protocol.AuthDomain(cfg.domain), "axchg", args)
	if len(name) > 253 {
		t.Fatalf("first QNAME=%d", len(name))
	}
	args = []string{"0123456789abcdef", "ffffffff", "r-1c00-ffff-ffffffff", "a-ffffffff", "ffffffff", "abcdefg"}
	if n := len(protocol.JoinNameFast(protocol.AuthDomain(cfg.domain), "axchg", args)); n > 253 {
		t.Fatalf("continuation QNAME=%d", n)
	}
}

func TestCapabilityTCDoesNotDowngrade(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var old atomic.Int32
	server := &dns.Server{UDPSize: 8192, PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if !strings.Contains(q.Question[0].Name, ".v5.") && !strings.Contains(q.Question[0].Name, ".v4.") && !strings.Contains(q.Question[0].Name, ".v3.") {
			old.Add(1)
		}
		r := new(dns.Msg)
		r.SetReply(q)
		r.Truncated = true
		w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	mode := &atomic.Int32{}
	cfg := config{domain: "files.test", pass: "secret", dnsServer: "127.0.0.1", dnsPort: strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port), retries: 1, protocolMode: mode, udpOnly: true}
	r := newTxtResolver(cfg)
	defer r.close()
	_, _, _, _, err = agentPollVersioned(cfg, r)
	if !errors.Is(err, errDNSResponseTruncated) || mode.Load() != agentProtocolUnknown || old.Load() != 0 {
		t.Fatalf("err=%v mode=%d old=%d", err, mode.Load(), old.Load())
	}
}

func TestQueuedExchangeUsesBudgetLearnedBeforeGrant(t *testing.T) {
	queries := make(chan string, 1)
	ip, port := startProxyTXTStub(t, func(name string) (string, bool) {
		queries <- name
		return "ACK 0", true
	})
	mode := &atomic.Int32{}
	mode.Store(agentProtocolV3)
	scheduler := newFairQueryScheduler(1)
	release, err := scheduler.acquire("busy", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	cfg := config{domain: "files.test", dnsServer: ip, dnsPort: port, retries: 1, protocolMode: mode, queryScheduler: scheduler}
	r := newTxtResolver(cfg)
	defer r.close()
	cancel := make(chan struct{})
	defer close(cancel)
	ts := &tunnelSession{}
	result := make(chan error, 1)
	go func() {
		_, err := agentExchange(cfg, r, ts, "0123456789abcdef", 0, nil, protocol.AuthDomain(cfg.domain), cancel)
		result <- err
	}()
	waitQueued(t, scheduler, 1)
	// Another connection learns the path ceiling while this worker waits.
	for r.budget() > 896 {
		r.shrinkBudget(r.budget())
	}
	release()
	release = nil
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued exchange did not finish")
	}
	name := <-queries
	if !strings.Contains(name, ".r-380-0.a-0.1.") {
		t.Fatalf("queued request used stale budget or changed nonce/offset: %s", name)
	}
	if ts.nonce.Load() != 1 {
		t.Fatal("refreshing the budget advanced the nonce")
	}
	scheduler.mu.Lock()
	active := scheduler.active
	scheduler.mu.Unlock()
	if active != 0 {
		t.Fatal("exchange retained its scheduler slot")
	}
}

func TestFragmentBudgetDoesNotGrowWithSharedCeiling(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mode := &atomic.Int32{}
	mode.Store(agentProtocolV3)
	cfg := config{domain: "files.test", dnsServer: "127.0.0.1", dnsPort: strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port), retries: 1, protocolMode: mode, queryScheduler: newFairQueryScheduler(1)}
	r := newTxtResolver(cfg)
	defer r.close()
	r.responseBudget = 128
	queries := make(chan string, 2)
	payload := strings.Repeat("x", 200)
	server := &dns.Server{UDPSize: 8192, PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Name
		queries <- name
		offset := 0
		for _, label := range strings.Split(name, ".") {
			if strings.HasPrefix(label, "r-") {
				value, _ := strconv.ParseUint(strings.Split(label, "-")[2], 16, 16)
				offset = int(value)
			}
		}
		if offset == 0 {
			// Other streams may raise the shared ceiling after this exchange
			// has already accepted its first, smaller fragment.
			r.budgetMu.Lock()
			r.responseBudget = gproxy.MaxResponseBudget
			r.budgetMu.Unlock()
		}
		response := new(dns.Msg)
		response.SetReply(q)
		response.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"ACK 0", fmt.Sprintf("PART 1 %x c8", offset), payload[offset:min(offset+128, len(payload))]}}}
		_ = w.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	args := []string{"0123456789abcdef", "0", "a-0", "1", "abcdefg"}
	segments, err := exchangeWithBudget(cfg, r, args[0], args, nil, protocol.AuthDomain(cfg.domain), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(segments) != 3 || segments[1] != "DATA 1" || segments[2] != payload {
		t.Fatalf("reassembly changed: %v", segments)
	}
	first, second := <-queries, <-queries
	if !strings.Contains(first, ".r-80-0.a-0.1.") || !strings.Contains(second, ".r-80-80-1.a-0.1.") {
		t.Fatalf("fragment budget grew or nonce/sequence/offset changed: %s ; %s", first, second)
	}
}
