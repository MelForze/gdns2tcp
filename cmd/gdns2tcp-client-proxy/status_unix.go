//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// startStatusDump (D1) installs the SIGUSR1 diagnostic hook: every signal
// writes one compact state slice to stderr without touching the running
// tunnel -- no restart, no lock contention on request paths. Kept in its own
// build-constrained file because syscall.SIGUSR1 does not exist on Windows
// (there is an equivalent stub that does nothing there).
func startStatusDump(ctx context.Context, cfg *config, sel *dnsSelection) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				fmt.Fprint(os.Stderr, statusSnapshot(cfg, sel))
			}
		}
	}()
}
