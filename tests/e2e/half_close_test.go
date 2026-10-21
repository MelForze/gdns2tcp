package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestHalfCloseKeepsStreamingTargetReply(t *testing.T) {
	testHalfCloseReply(t, 34, false)
}

func TestHalfCloseIdleTargetIsReleased(t *testing.T) {
	testHalfCloseReply(t, 1, true)
}

func testHalfCloseReply(t *testing.T, chunks int, keepOpen bool) {
	t.Helper()
	const secret = "half-close-secret"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	payload := bytes.Repeat([]byte("reply"), 64)
	release := make(chan struct{})
	defer close(release)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Duration(chunks+10) * time.Second))
		_, _ = io.Copy(io.Discard, c) // response starts only after request EOF
		for i := 0; i < chunks; i++ {
			if _, err := c.Write(payload); err != nil {
				return
			}
			time.Sleep(time.Second)
		}
		if keepOpen {
			<-release
		}
	}()
	agent := exec.Command(bin(t, "gdns2tcp-client-proxy"), "-d", "files.example.com", "-p", secret, "-ds", "127.0.0.1", "-dp", fmt.Sprint(s.dnsPort), "-tcp", "-poll-min", "20ms", "-poll-max", "100ms")
	agent.Stderr = os.Stderr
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
	_ = op.SetDeadline(time.Now().Add(time.Duration(chunks+10) * time.Second))
	if _, err := op.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := op.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(op)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat(payload, chunks)
	if !bytes.Equal(got, want) {
		t.Fatalf("half-close reply truncated: got %d want %d bytes", len(got), len(want))
	}
}
