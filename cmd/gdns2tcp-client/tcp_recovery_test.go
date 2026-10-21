package main

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func recoveryDNSServer(t *testing.T, handle func(net.Conn, int)) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := int(accepted.Add(1))
			go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(time.Second)); handle(c, n) }()
		}
	}()
	return ln.Addr().String(), &accepted
}

func readRecoveryQuery(c net.Conn) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(c, prefix[:]); err != nil {
		return nil, err
	}
	q := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	_, err := io.ReadFull(c, q)
	return q, err
}

func TestTCPRecoveryRepeatedEOFIsBounded(t *testing.T) {
	addr, accepted := recoveryDNSServer(t, func(c net.Conn, _ int) { _, _ = readRecoveryQuery(c) })
	p := newTCPPool(addr)
	t.Cleanup(p.close)
	q, _ := buildTXTQuery("x.files.test", 1)
	done := make(chan error, 1)
	go func() { _, err := p.exchange(q, 200*time.Millisecond); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("repeated EOF succeeded")
		}
	case <-time.After(time.Second):
		p.close()
		<-done
		t.Fatal("repeated EOF ignored retry/deadline budget")
	}
	if n := accepted.Load(); n > 2*tcpPoolMaxRetries {
		t.Fatalf("connections=%d, max=%d", n, 2*tcpPoolMaxRetries)
	}
}

func TestTCPRecoverySharesPoolDeadline(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	addr, _ := recoveryDNSServer(t, func(c net.Conn, _ int) { _, _ = readRecoveryQuery(c); <-release })
	p := newTCPPool(addr)
	defer p.close()
	q, _ := buildTXTQuery("x.files.test", 1)
	start := time.Now()
	_, err := p.exchange(q, 80*time.Millisecond)
	if err == nil {
		t.Fatal("blackhole succeeded")
	}
	if elapsed := time.Since(start); elapsed > 180*time.Millisecond {
		t.Fatalf("timeout multiplied by rotation: %v", elapsed)
	}
}

func TestTCPRecoverySingleEOFAndConcurrentClose(t *testing.T) {
	addr, _ := recoveryDNSServer(t, func(c net.Conn, n int) {
		q, err := readRecoveryQuery(c)
		if err != nil || n == 1 {
			return
		}
		resp := makeTXTResp(binary.BigEndian.Uint16(q), "OK")
		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], uint16(len(resp)))
		_, _ = c.Write(append(prefix[:], resp...))
	})
	p := newTCPPool(addr)
	defer p.close()
	q, _ := buildTXTQuery("x.files.test", 1)
	if _, err := p.exchange(q, time.Second); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { p.close(); close(closed) }()
	_, _ = p.exchange(q, time.Second)
	<-closed
}
