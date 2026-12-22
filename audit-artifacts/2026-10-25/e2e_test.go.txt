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

func TestAuditTargetHalfCloseKeepsOperatorUpload(t *testing.T) {
	const secret = "audit-halfclose"
	s := startServer(t, "files.example.com", secret, true)
	s.waitReady(t, secret)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetRead := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			targetRead <- nil
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		// Target ends only its response direction; its request direction is open.
		_, _ = c.Write([]byte("ready"))
		_ = c.(*net.TCPConn).CloseWrite()
		data, _ := io.ReadAll(c)
		targetRead <- data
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
	_ = op.SetDeadline(time.Now().Add(10 * time.Second))
	greeting, err := io.ReadAll(op)
	if err != nil {
		t.Fatal(err)
	}
	if string(greeting) != "ready" {
		t.Fatalf("greeting=%q", greeting)
	}
	payload := bytes.Repeat([]byte("request-after-target-FIN"), 64)
	_, writeErr := op.Write(payload)
	_ = op.(*net.TCPConn).CloseWrite()
	got := <-targetRead
	if !bytes.Equal(got, payload) {
		t.Fatalf("target half-close lost operator request: got %d want %d bytes; operator Write error=%v", len(got), len(payload), writeErr)
	}
}
