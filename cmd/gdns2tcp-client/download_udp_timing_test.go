package main

import (
	"net"
	"testing"
	"time"
)

func TestDownloadUDPDoesNotTreatIsolatedLossAsSizeLimit(t *testing.T) {
	b := &downloadWireBatch{current: 14, maximum: 14, udp: true}
	err := &net.DNSError{IsTimeout: true, Err: "timeout"}
	b.failed(14, err)
	if b.limit() != 14 {
		t.Fatal("one lost packet was treated as a proven size limit")
	}
	b.succeeded(20 * time.Millisecond)
	b.failed(14, err)
	if b.limit() != 14 {
		t.Fatal("successful response did not reset isolated-loss evidence")
	}
	b.failed(14, err)
	if b.limit() != 7 {
		t.Fatal("consecutive large losses did not reduce size")
	}
	b.failed(7, errDNSResponseTruncated)
	if b.limit() != 3 {
		t.Fatal("explicit truncation did not reduce size immediately")
	}
}

func TestDownloadUDPLearnsBoundedRetransmitTimeout(t *testing.T) {
	b := &downloadWireBatch{current: 14, maximum: 14, udp: true}
	if got := b.queryTimeout(5 * time.Second); got != 5*time.Second {
		t.Fatal("unmeasured path timeout changed")
	}
	b.succeeded(20 * time.Millisecond)
	if got := b.queryTimeout(5 * time.Second); got != 250*time.Millisecond {
		t.Fatalf("fast measured UDP path still waits %v for a lost packet", got)
	}
	if got := b.queryTimeout(100 * time.Millisecond); got > 100*time.Millisecond {
		t.Fatal("learned timeout exceeded explicit resolver timeout")
	}
	b.udp = false
	if got := b.queryTimeout(5 * time.Second); got != 5*time.Second {
		t.Fatal("UDP timing policy changed TCP transport")
	}
}

func TestDownloadUDPShortBatchCanReduceConfiguredCeiling(t *testing.T) {
	b := &downloadWireBatch{current: 14, maximum: 14, udp: true}
	b.failed(10, errDNSResponseTruncated)
	if b.limit() != 5 {
		t.Fatalf("short logical batch retained unusable size: %d", b.limit())
	}
}
