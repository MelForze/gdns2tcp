package dnsserver

import (
	"strconv"
	"time"

	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// aeof closes only the target-to-operator direction after its final write
// sequence has reached the operator socket. The MAC binds that final sequence;
// duplicates are safe, and the opposite direction retains its normal lifetime.
func (s *Server) proxyAgentEOF(args []string, now time.Time) []string {
	if !s.allowProxy || s.reverse == nil {
		return []string{proxyDisabledResponse}
	}
	if len(args) != 3 {
		return []string{"ERR malformed"}
	}
	cid := toLowerFast(args[0])
	if !gproxy.ValidTunnelLabel(cid) {
		return []string{"ERR bad cid"}
	}
	final, err := strconv.ParseUint(args[1], 16, 64)
	if err != nil {
		return []string{"ERR bad seq"}
	}
	s.reverse.mu.Lock()
	rc := s.reverse.conns[cid]
	s.reverse.mu.Unlock()
	if rc == nil {
		return []string{"CLOSED"}
	}
	if !protocol.VerifySessionMAC(rc.sessionKey, "aeof", final, args[2]) {
		return []string{proxyAuthFailResponse}
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.agentClosed {
		return []string{"CLOSED"}
	}
	if rc.agentEOF {
		return []string{"OK"}
	}
	// seqAgentIn advances at reservation time; the writev must finish too.
	if rc.seqAgentIn != final || rc.operatorWritesInFlight.Load() != 0 {
		return []string{"ERR retry"}
	}
	half, ok := rc.operator.(interface{ CloseWrite() error })
	if !ok {
		return []string{"ERR half-close unsupported"}
	}
	if err := half.CloseWrite(); err != nil {
		return []string{"ERR half-close"}
	}
	rc.agentEOF = true
	rc.expires = now.Add(reverseTTL)
	return []string{"OK"}
}
