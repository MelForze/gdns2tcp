package soak

import (
	"net"
	"strconv"
	"testing"
)

func TestSoakReserveDNSPort(t *testing.T) {
	port, release := soakReserveDNSPort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if tcp, err := net.Listen("tcp", addr); err == nil {
		_ = tcp.Close()
		t.Fatal("DNS TCP port was not reserved")
	}
	if udp, err := net.ListenPacket("udp", addr); err == nil {
		_ = udp.Close()
		t.Fatal("DNS UDP port was not reserved")
	}

	release()
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("DNS TCP port was not released: %v", err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("DNS UDP port was not released: %v", err)
	}
	t.Cleanup(func() { _ = udp.Close() })
}
