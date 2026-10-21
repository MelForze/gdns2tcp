package main

import (
	"testing"
	"time"
)

func TestHalfCloseActivityTracksReplyAndPendingACK(t *testing.T) {
	var a halfCloseActivity
	now := time.Unix(100, 0)
	if a.idle(now, 5*time.Second) {
		t.Fatal("open direction is not half-closed")
	}
	a.closedAt.Store(now.UnixNano())
	if !a.idle(now.Add(6*time.Second), 5*time.Second) {
		t.Fatal("idle target was not released")
	}
	a.lastData.Store(now.Add(4 * time.Second).UnixNano())
	if a.idle(now.Add(6*time.Second), 5*time.Second) {
		t.Fatal("active reply was treated as idle")
	}
	a.pendingWrites.Add(1)
	if a.idle(now.Add(time.Minute), 5*time.Second) {
		t.Fatal("pending ACK was discarded")
	}
	a.pendingWrites.Add(-1)
	a.lastData.Store(now.Add(time.Minute).UnixNano())
	if a.idle(now.Add(time.Minute+time.Second), 5*time.Second) {
		t.Fatal("successful delivery did not extend grace")
	}
	if !a.idle(now.Add(2*time.Minute), 5*time.Second) {
		t.Fatal("finished delivery never became idle")
	}
}
