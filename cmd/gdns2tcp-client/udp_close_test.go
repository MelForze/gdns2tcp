package main

import (
	"net"
	"testing"
	"time"
)

func TestUDPPoolCloseInterruptsCheckedOutSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	arrived := make(chan struct{})
	go func() { b := make([]byte, 4096); _, _, _ = pc.ReadFrom(b); close(arrived) }()
	p := newUDPPool(pc.LocalAddr().String())
	defer p.close()
	q, _ := buildTXTQuery("close.files.test", 1)
	done := make(chan error, 1)
	go func() {
		_, release, err := p.exchange(q, 3*time.Second)
		if release != nil {
			release()
		}
		done <- err
	}()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("query never reached UDP peer")
	}
	p.close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closed socket returned success")
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("close left checked-out UDP read blocked")
	}
}
