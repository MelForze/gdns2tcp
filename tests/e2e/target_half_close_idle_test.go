package e2e

import (
	"fmt"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"
)

func TestTargetHalfCloseIdleRequestDirectionReleased(t *testing.T) {
	const secret = "target-idle-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetEOF := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			targetEOF <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		_, _ = c.Write([]byte("ready"))
		_ = c.(*net.TCPConn).CloseWrite()
		_, err = io.Copy(io.Discard, c)
		targetEOF <- err
	}()
	agent := exec.Command(bin(t, "gdns2tcp-client-proxy"), "-d", "files.example.com", "-p", secret, "-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort), "-tcp", "-poll-min", "20ms", "-poll-max", "100ms")
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Process.Kill(); _, _ = agent.Process.Wait() })
	var op net.Conn
	deadline := time.Now().Add(10 * time.Second)
	for {
		op, err = socks5ConnectE2E(s.socksAdr, secret, ln.Addr().String())
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer op.Close()
	_ = op.SetDeadline(time.Now().Add(10 * time.Second))
	if b, err := io.ReadAll(op); err != nil || string(b) != "ready" {
		t.Fatalf("greeting %q: %v", b, err)
	}
	// The operator keeps its write half open but sends no request.
	select {
	case err := <-targetEOF:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("target FIN left an idle request direction alive")
	}
}
