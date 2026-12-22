package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"

	"github.com/miekg/dns"
)

// Regression for the wake-via-EMPTY liveness fix (BUG-5 follow-up, 2026-12-20,
// live trap TestSOCKSStreamThroughCappedUDPWithoutTCP): the server hands the
// OLDEST UN-ACKED read seq to every concurrent poller; once one of them wins
// and its read-ack retires the seq, the server answers every further fetch for
// it with a CLEAN "EMPTY". That is provably a dead sequence and must abort the
// fetch immediately — riding the generous corrupt-fail budget pinned losers to
// up to retries*16 slow scheduler slots and stalled the tunnel behind them.
func TestIsTerminalReadHeadShapes(t *testing.T) {
	cases := []struct {
		segs []string
		want bool
	}{
		{[]string{"EMPTY"}, true},
		{[]string{"CLOSED"}, true},
		{[]string{"ACK 0", "EMPTY"}, true},
		{[]string{"ACK 3c", "CLOSED"}, true},
		{[]string{"ACK 0", "DATA 1", "QUJD"}, false},
		{[]string{"ACK 0", "PART 1 0 c8", "QUJD"}, false},
		{[]string{"ACK 0"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := isTerminalReadHead(c.segs); got != c.want {
			t.Fatalf("isTerminalReadHead(%q) = %v, want %v", c.segs, got, c.want)
		}
	}
}

// A clean "EMPTY" mid-assembly retires the fetch on the spot: no corrupt-fail
// storm, no offset rollback — the caller retries a fresh exchange which picks
// the CURRENT oldest un-acked seq and goes productive again.
func TestMidAssemblyCleanEmptyRetiresFetchImmediately(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mode := &atomic.Int32{}
	mode.Store(agentProtocolV3)
	// retries=5 would give the corrupt-fail budget 5*16=80 slow retries: the
	// wall assert below proves the fetch does not ride that budget.
	cfg := config{domain: "files.test", dnsServer: "127.0.0.1", dnsPort: strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port), retries: 5, protocolMode: mode, queryScheduler: newFairQueryScheduler(1)}
	r := newTxtResolver(cfg)
	defer r.close()
	r.responseBudget = 128
	queries := make(chan string, 16)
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
		txt := []string{"ACK 0"}
		if offset == 0 {
			txt = append(txt, fmt.Sprintf("PART 1 0 %x", len(payload)), payload[:128])
		} else {
			// The winner's read-ack retired seq 1 while this fetch is still
			// assembling it: the server now answers the clean terminal head.
			txt = append(txt, "EMPTY")
		}
		response := new(dns.Msg)
		response.SetReply(q)
		response.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: txt}}
		_ = w.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	args := []string{"0123456789abcdef", "0", "a-0", "1", "abcdefg"}
	start := time.Now()
	_, err = exchangeWithBudget(cfg, r, args[0], args, nil, protocol.AuthDomain(cfg.domain), nil)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "retired mid-assembly") {
		t.Fatalf("want retired-sequence abort, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("clean EMPTY rode the corrupt-fail budget: took %v", elapsed)
	}
	n := len(queries)
	if n > 4 {
		t.Fatalf("clean EMPTY should abort after ~2 queries, saw %d", n)
	}
}
