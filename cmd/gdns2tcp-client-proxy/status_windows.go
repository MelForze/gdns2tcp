//go:build windows

package main

import "context"

// startStatusDump: SIGUSR1 has no Windows analogue, so the D1 status dumper is
// a no-op there. The call site stays portable across platforms.
func startStatusDump(context.Context, *config, *dnsSelection) {}
