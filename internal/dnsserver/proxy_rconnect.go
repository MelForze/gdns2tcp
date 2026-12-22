package dnsserver

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// reverseDialTimeout bounds the server-side target dial for an agent-initiated
// reverse tunnel (rconnect). Matches the reverseOpenTimeout the SOCKS path
// spends waiting on the agent's own target dial, so both open flows fail at a
// comparable pace.
const reverseDialTimeout = 10 * time.Second

// reverseOpenFlight de-duplicates concurrent rconnect queries for one cid: a
// DNS retry can race the original query's reply and a hedge partner can
// deliver the same QNAME twice in flight. At most one target dial runs per
// cid, and every duplicate observes the winner's exact reply — the open-time
// half of the "bytes exactly once" contract (the transfer side is already
// covered by the awrite seq replay and the retained-outbound read ACK).
type reverseOpenFlight struct {
	done  chan struct{}
	reply []string // written once before done closes; safe to read after <-done
}

// noteClosedLocked records a finished (or failed) tunnel's cid in the
// agent-initiated-open replay guard. A rconnect QNAME stays HMAC-valid for
// VerifyAuthWindowMinutes, so the guard refuses to dial a second time for a
// cid that already had its one open — a replay can neither resurrect a dead
// tunnel nor duplicate a live one's target connection. Caller must hold
// reverseState.mu.
func (r *reverseState) noteClosedLocked(rc *reverseConn) {
	if rc == nil {
		return
	}
	cid := rc.cid
	if !gproxy.ValidCID(cid) {
		return
	}
	if r.closedCids == nil {
		r.closedCids = make(map[string]time.Time)
	}
	r.closedCids[cid] = time.Now()
}

// proxyAgentConnect handles rconnect — TIER F reverse port-forward, the exact
// inverse of the SOCKS path: a LAN host connected to the agent's
// -reverse-listen port, and the agent asks US to dial TARGET_HOST:TARGET_PORT
// in the server's network. After the OK reply the tunnel rides the ordinary
// awrite/aread/axchg machinery with rc.operator bound to the dialed target
// socket (reversePumpOperator feeds its bytes to the agent; awrite chunks are
// written into it verbatim).
//
// Wire (command HMAC — the apoll/aopen family; no session MAC exists before
// the tunnel opens):
//
//	cid . <target b32 labels> ... . ["v5"] . ts . token . rconnect . domain
//
// The agent mints the cid itself, so key derivation (secret+cid) is available
// to both sides before the first query. Replies: "OK [<slot>]" once the tunnel
// is live — byte-identical on retransmits (idempotent); "ERR malformed"/"ERR
// target" for bad input; "ERR capacity" at the shared SOCKS+reverse conn cap;
// "ERR denied" when -reverse-allow-target excludes the target; "ERR refused",
// "ERR timeout", "ERR unreachable" for dial failures; "ERR cid" when the cid
// is already bound to a different target; "ERR closed" for a late replay of a
// finished (or failed) open — a dial is therefore never issued twice for one
// cid, so a replayed query can neither resurrect a dead tunnel nor duplicate
// a byte of a live one.
func (s *Server) proxyAgentConnect(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	payload, ts, mac, ok := splitAuthenticatedArgs(args)
	if !ok || !protocol.VerifyAuth(s.secret, s.authDomain, "rconnect", payload, ts, mac, now) {
		return []string{proxyAuthFailResponse}
	}
	if len(payload) < 2 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(payload[0])
	if !gproxy.ValidCID(cid) {
		return []string{"ERR malformed"}
	}
	wireV5 := false
	targetLabels := payload[1:]
	if isWireMarker(toLowerFast(targetLabels[len(targetLabels)-1])) {
		wireV5 = true
		targetLabels = targetLabels[:len(targetLabels)-1]
	}
	if len(targetLabels) == 0 {
		return []string{"ERR malformed"}
	}
	host, port, err := gproxy.DecodeTarget(targetLabels)
	if err != nil {
		return []string{"ERR target"}
	}
	// The agent validated its flag pre-encode, but the wire is untrusted:
	// re-run the shared gate on the decoded tuple before any dial.
	host, port, err = gproxy.ParseTarget(net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return []string{"ERR target"}
	}
	target := strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))
	if !s.reverseTargetAllowed(target) {
		return []string{"ERR denied"}
	}

	s.reverse.mu.Lock()
	if rc, exists := s.reverse.conns[cid]; exists {
		s.reverse.mu.Unlock()
		rc.mu.Lock()
		same := rc.target == target && !rc.opClosed && !rc.agentClosed
		rc.mu.Unlock()
		if same {
			return s.aopenReply(wireV5, rc)
		}
		return []string{"ERR cid"}
	}
	if _, dead := s.reverse.closedCids[cid]; dead {
		s.reverse.mu.Unlock()
		return []string{"ERR closed"}
	}
	if flight, dup := s.reverse.opening[cid]; dup {
		s.reverse.mu.Unlock()
		select {
		case <-flight.done:
			return append([]string(nil), flight.reply...)
		case <-time.After(reverseDialTimeout + 5*time.Second):
			return []string{"ERR timeout"}
		}
	}
	if len(s.reverse.conns)-s.reverse.slotLive >= s.reverse.maxConns {
		s.reverse.mu.Unlock()
		return []string{"ERR capacity"}
	}
	flight := &reverseOpenFlight{done: make(chan struct{})}
	s.reverse.opening[cid] = flight
	s.reverse.mu.Unlock()

	reply := s.completeReverseOpen(cid, target, wireV5, now)

	s.reverse.mu.Lock()
	delete(s.reverse.opening, cid)
	if !strings.HasPrefix(reply[0], "OK") {
		// The dial (or its fallible setup) consumed the cid: a retransmitted
		// QNAME must not dial a second time. "ERR closed" is the honest answer
		// for a straggler whose twin already failed.
		s.reverse.closedCids[cid] = now
	}
	s.reverse.mu.Unlock()
	flight.reply = reply
	close(flight.done)
	return reply
}

// completeReverseOpen performs the fallible half of a reverse open: dial the
// target, build the tunnel state, register it, and start pumping target bytes
// toward the agent. Caller has already reserved cid in reverseState.opening.
func (s *Server) completeReverseOpen(cid, target string, wireV5 bool, now time.Time) []string {
	dst, err := net.DialTimeout("tcp", target, reverseDialTimeout)
	if err != nil {
		return []string{classifyReverseDialError(err)}
	}
	tuneTCPConn(dst) // Шаг G: kill Nagle, arm keepalive — same as the SOCKS path.
	aead, err := gproxy.SessionAEAD(s.secret, cid)
	if err != nil {
		_ = dst.Close()
		return []string{"ERR malformed"}
	}
	compressor, err := gproxy.GetCompressor()
	if err != nil {
		_ = dst.Close()
		return []string{"ERR internal"}
	}
	rc := &reverseConn{
		target:     target,
		operator:   dst,
		aead:       aead,
		sessionKey: protocol.DeriveSessionKey(s.secret, cid),
		expires:    now.Add(reverseTTL),
		// A rconnect tunnel has no SOCKS handshake to answer, but openReady
		// must stay non-nil: every existing open path (including a stray
		// aopen for this cid) may touch it.
		openReady:  make(chan struct{}),
		openStatus: 0x00,
		outbound:   make(map[uint64]outboundProxyResponse),
		cid:        cid,
	}
	rc.opCond = sync.NewCond(&rc.mu)
	rc.codec.Store(compressor)

	s.reverse.mu.Lock()
	s.reverse.conns[cid] = rc
	s.reverse.mu.Unlock()
	s.metrics.TunnelsOpened.Add(1)
	s.logger.Printf("rconnect open cid=%s target=%s", cid, target)
	// target socket → opToAgent → aread; the same pump the SOCKS path uses.
	go s.reversePumpOperator(cid, rc)
	return s.aopenReply(wireV5, rc)
}

// classifyReverseDialError maps a target dial failure onto the reply words the
// agent logs and aborts on. "refused" is matched textually instead of via
// errors.Is(syscall.ECONNREFUSED) so the handler compiles identically on the
// windows build targets; both unix ("connection refused") and windows
// ("actively refused it") renderings contain the word.
func classifyReverseDialError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "ERR timeout"
	}
	if strings.Contains(strings.ToLower(err.Error()), "refused") {
		return "ERR refused"
	}
	return "ERR unreachable"
}

// reverseTargetAllowed reports whether the server may dial target on behalf of
// an agent-initiated reverse tunnel. A nil map (no -reverse-allow-target) keeps
// the SOCKS trust model: the shared secret fully authorizes dialing targets in
// the server's network. With the flag set, only the listed host:port entries
// are reachable through the tunnel — a compromised agent cannot pivot at
// internal addresses the operator did not name.
func (s *Server) reverseTargetAllowed(target string) bool {
	if s.reverseAllowTargets == nil {
		return true
	}
	_, ok := s.reverseAllowTargets[strings.ToLower(target)]
	return ok
}

// normalizeReverseTargets parses the -reverse-allow-target entries into the
// canonical "host:port" key form (lowercased host) shared with the rconnect
// handler's dial key. Exported logic lives in gproxy.ParseTarget so the same
// rules gate the agent's -reverse-target flags.
func normalizeReverseTargets(entries []string) (map[string]struct{}, error) {
	allow := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		host, port, err := gproxy.ParseTarget(entry)
		if err != nil {
			return nil, fmt.Errorf("reverse allow target %q: %w", entry, err)
		}
		allow[strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))] = struct{}{}
	}
	return allow, nil
}
