package main

import (
	"testing"
	"time"
)

func TestClosedResolverStopsRetryBackoff(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		name := "udp"
		if tcp {
			name = "tcp"
		}
		t.Run(name, func(t *testing.T) {
			r := newTxtResolver(config{dnsServer: "127.0.0.1", dnsPort: "53", tcp: tcp, retries: 5})
			r.close()
			started := time.Now()
			_, err := r.query("closed.files.test")
			if !isFatalAxchgError(err) {
				t.Fatalf("closed resolver error: %v", err)
			}
			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("closed resolver kept retrying for %v", elapsed)
			}
		})
	}
}

func TestClosedResolverStopsOpenConfirmation(t *testing.T) {
	cfg := config{domain: "files.test", pass: "secret", dnsServer: "127.0.0.1", dnsPort: "53", retries: 1}
	r := newTxtResolver(cfg)
	r.close()
	_, err := confirmAgentOpenUntil(cfg, r, "0123456789abcdef", "fedcba9876543210", "ok", time.Now().Add(200*time.Millisecond))
	if !isFatalAxchgError(err) {
		t.Fatalf("open confirmation retried a permanently closed resolver: %v", err)
	}
}
