package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"gdns2tcp/internal/protocol"
)

func agentEOF(cfg config, resolver *txtResolver, ts *tunnelSession, cid string, final uint64, cancel <-chan struct{}) error {
	args := []string{ts.wireID(cid), strconv.FormatUint(final, 16), protocol.SessionMAC(ts.sessionKey, "aeof", final)}
	domains := cfg.retryShardAuthDomains()
	names := make([]string, len(domains))
	for i, domain := range domains {
		names[i] = protocol.JoinNameFast(domain, "aeof", args)
	}
	// A write ACK can race the final writev's completion. Retry the same FIN
	// through that small drain window; it never advances any payload cursor.
	deadline := time.Now().Add(35 * time.Second)
	for {
		select {
		case <-cancel:
			return context.Canceled
		default:
		}
		answer, err := resolver.queryNamesUntil(names, deadline)
		if err != nil {
			return err
		}
		if answer == "OK" {
			return nil
		}
		if answer != "ERR retry" || !time.Now().Before(deadline) {
			return fmt.Errorf("server returned %s", answer)
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-cancel:
			timer.Stop()
			return context.Canceled
		case <-timer.C:
		}
	}
}
