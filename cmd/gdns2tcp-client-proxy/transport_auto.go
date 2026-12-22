package main

// transport_auto.go (D2) — the single source of truth for "may the tunnel
// switch transport on its own, or must it leave the operator's choice alone?".
// The user's explicit -tcp / -udp-only always wins: auto-promotion is only
// allowed when neither was given on the command line (or via env, which goes
// through the same flag values). Both promotion sites (delegation-discovered
// tcpRequired, and a UDP probe that was truncated TC=1) go through this one
// predicate so the rule can never drift apart between call sites again.
//
// Deliberately conservative: this decides only WHETHER an already-identified,
// conclusive signal may be acted on. It never invents a switch from an
// ambiguous signal (a lone timeout, a single lossy round) — those stay put to
// avoid false transport flapping. See UPGRADE.md (D2) for the expected
// behaviour: no false variations, no transitions caused by anything other
// than the conclusive triggers.
func canAutoPromoteToTCP(tcpExplicit, udpOnlyExplicit bool) bool {
	return !tcpExplicit && !udpOnlyExplicit
}
