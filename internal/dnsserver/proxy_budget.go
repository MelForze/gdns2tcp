package dnsserver

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gdns2tcp/internal/codec"
	"gdns2tcp/internal/protocol"
	gproxy "gdns2tcp/internal/proxy"
)

// r-<base64-byte-budget>-<offset>[-<sequence>] changes only response presentation. The
// nonce still identifies one immutable, retained ciphertext and one write.
// A retry may shrink its fragment without resealing DATA under a reused AEAD
// nonce or draining another stream chunk. ACK releases only complete DATA.
func (s *Server) proxyAgentExchange(args []string, now time.Time, extra [][]byte) []string {
	end := len(args) - 2
	if end > 2 && strings.HasPrefix(strings.ToLower(args[end-1]), "a-") {
		end--
	}
	if end <= 2 || !strings.HasPrefix(strings.ToLower(args[end-1]), "r-") {
		return s.proxyAgentExchangeFull(args, now, gproxy.MaxReadBytes, extra)
	}
	fields := strings.Split(args[end-1], "-")
	if len(fields) != 3 && len(fields) != 4 {
		return []string{"ERR bad budget"}
	}
	budget, err := strconv.ParseUint(fields[1], 16, 16)
	if err != nil || budget < gproxy.MinResponseBudget || budget > gproxy.MaxResponseBudget {
		return []string{"ERR bad budget"}
	}
	offset, err := strconv.ParseUint(fields[2], 16, 16)
	if err != nil {
		return []string{"ERR bad offset"}
	}
	stripped := append([]string(nil), args[:end-1]...)
	stripped = append(stripped, args[end:]...)
	maxRead := min(gproxy.MaxReadBytes, int(budget)*3/4-32)
	var response []string
	if len(fields) == 4 {
		seq, parseErr := strconv.ParseUint(fields[3], 16, 32)
		if parseErr != nil || seq == 0 {
			return []string{"ERR bad sequence"}
		}
		if !s.allowProxy || s.reverse == nil {
			return []string{proxyDisabledResponse}
		}
		s.reverse.mu.Lock()
		rc := s.reverse.conns[toLowerFast(args[0])]
		s.reverse.mu.Unlock()
		if rc == nil {
			return []string{"CLOSED"}
		}
		nonce, nonceErr := strconv.ParseUint(args[len(args)-2], 16, 64)
		if nonceErr != nil || !protocol.VerifySessionMAC(rc.sessionKey, "axchg", nonce, args[len(args)-1]) {
			return []string{proxyAuthFailResponse}
		}
		// Optional read ACK lives immediately before the nonce/smac trailer
		// (`a-<hex>`, same positional contract as proxyAgentExchangeFull).
		// This branch used to skip it entirely: every client confirm sent on
		// the fragment-retry path was dropped on the floor, so a corruption
		// recovery still left the real retention blockage in place — the
		// oldest un-acked chunk kept replaying forever (BUG-5 wedge).
		readAck := uint64(0)
		if ackEnd := len(args) - 2; ackEnd > 0 && strings.HasPrefix(toLowerFast(args[ackEnd-1]), "a-") {
			if ra, perr := strconv.ParseUint(args[ackEnd-1][2:], 16, 64); perr == nil {
				readAck = ra
			}
		}
		rc.mu.Lock()
		if readAck > 0 {
			rc.applyReadAck(readAck, now)
		}
		retained, ok := rc.outbound[seq]
		acked := seq <= rc.readAck
		rc.mu.Unlock()
		// The path exists to re-serve ONE retained read fragment, but a
		// fragment retry may still carry a write (labels on the classic
		// presentation, the bundle in ADDITIONAL). The write phase MUST run
		// before any ACK: this branch used to echo "ACK <writeSeq>" without
		// applying the chunks, and the agent advanced its job cursor past
		// undelivered sequences — a silent hole in the byte stream. The
		// apply is idempotent by sequence number (fast-path to "ACK" for
		// anything already stored), so the retry stays safe either way.
		writeSeq, werr := strconv.ParseUint(args[1], 16, 64)
		if werr != nil {
			return []string{"ERR bad seq"}
		}
		var dataLabels []string
		for _, lbl := range args[2 : end-1] {
			low := strings.ToLower(lbl)
			if low == gproxy.AxchgTCPMarker || strings.HasPrefix(low, "a-") || strings.HasPrefix(low, "r-") {
				continue
			}
			dataLabels = append(dataLabels, lbl)
		}
		writeStatus, writeFail := s.applyAxchgWritePhase(rc, writeSeq, dataLabels, extra, now)
		if writeFail != nil {
			return writeFail
		}
		if !ok {
			if acked {
				return []string{writeStatus, "EMPTY"}
			}
			return []string{"ERR missing sequence"}
		}
		response = append([]string{writeStatus}, retained.segments...)
	} else {
		// The write ciphertexts (labels or the C1 ADDITIONAL bundle) ride
		// every fragment of the retry; the write phase runs once per fresh
		// read nonce and is idempotent by sequence number either way.
		response = s.proxyAgentExchangeFull(stripped, now, maxRead, extra)
	}
	if len(response) < 3 || !strings.HasPrefix(response[1], "DATA ") {
		return response
	}
	payload := strings.Join(response[2:], "")
	if int(offset) >= len(payload) {
		return []string{"ERR bad offset"}
	}
	stop := min(len(payload), int(offset)+int(budget))
	out := []string{response[0], fmt.Sprintf("PART %s %x %x", strings.TrimPrefix(response[1], "DATA "), offset, len(payload))}
	return append(out, codec.ChunkString(payload[int(offset):stop], codec.TXTChunkSize)...)
}
