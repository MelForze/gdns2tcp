package e2e

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// lossyRelay is a deterministic UDP relay between the agent and the gdserver
// under test. It sits on 127.0.0.1 and forwards both directions, optionally
// dropping every Nth DNS RESPONSE (the lost-answer scenario O3 must recover
// from) and optionally pausing the whole tunnel (the transport-outage shape).
//
// Drops are deterministic (packet counters, no randomness) so a failed run
// reproduces exactly.
type lossyRelay struct {
	port         int
	serverAddr   string
	dropEveryNth int

	pause atomic.Bool

	mu       sync.Mutex
	respSeen int

	wg       sync.WaitGroup
	stopOnce sync.Once
	ln       net.PacketConn
}

// startLossyRelay binds a local UDP port and relays to serverAddr.
// dropEveryNth <= 0 disables drops.
func startLossyRelay(t *testing.T, serverAddr string, dropEveryNth int) *lossyRelay {
	t.Helper()
	port := freeUDPPort(t)
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	r := &lossyRelay{
		port:         port,
		serverAddr:   serverAddr,
		dropEveryNth: dropEveryNth,
		ln:           pc,
	}
	t.Cleanup(r.stop)
	r.wg.Add(1)
	go r.serve(pc)
	return r
}

// setPaused freezes the whole tunnel: every packet in both directions is
// dropped while paused, restoring the blackhole-outage shape without any
// bookkeeping on the peers.
func (r *lossyRelay) setPaused(paused bool) { r.pause.Store(paused) }

func (r *lossyRelay) stop() {
	r.stopOnce.Do(func() { _ = r.ln.Close() })
	r.wg.Wait()
}

// dropResponse reports whether this response packet is a scheduled drop.
func (r *lossyRelay) dropResponse() bool {
	if r.dropEveryNth <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.respSeen++
	return r.respSeen%r.dropEveryNth == 0
}

func (r *lossyRelay) serve(pc net.PacketConn) {
	defer r.wg.Done()
	serverUDP, err := net.ResolveUDPAddr("udp", r.serverAddr)
	if err != nil {
		return
	}
	// One upstream socket per client source address: UDP DNS pools use many
	// source ports, and a response must return to the exact socket that asked.
	var flowMu sync.Mutex
	flows := map[string]*net.UDPConn{}
	defer func() {
		flowMu.Lock()
		for _, up := range flows {
			_ = up.Close()
		}
		flowMu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if r.pause.Load() {
			continue // blackhole: drop the query, the client's retry logic heals
		}
		key := clientAddr.String()
		flowMu.Lock()
		up, ok := flows[key]
		if !ok {
			up, err = net.DialUDP("udp", nil, serverUDP)
			if err != nil {
				flowMu.Unlock()
				continue
			}
			flows[key] = up
			r.wg.Add(1)
			go r.upstream(up, clientAddr, pc, &flowMu, flows, key)
		}
		flowMu.Unlock()
		_, _ = up.Write(buf[:n])
	}
}

// upstream copies one flow's server responses back to its client, applying
// the deterministic response-drop schedule. It exits when its upstream
// socket is closed (relay shutdown) or the flow goes silent; on exit the
// flow entry is released so a later source port starts fresh.
func (r *lossyRelay) upstream(up *net.UDPConn, clientAddr net.Addr, pc net.PacketConn, flowMu *sync.Mutex, flows map[string]*net.UDPConn, key string) {
	defer r.wg.Done()
	defer func() {
		flowMu.Lock()
		if flows[key] == up {
			delete(flows, key)
		}
		flowMu.Unlock()
		_ = up.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		if r.pause.Load() || r.dropResponse() {
			continue // lost DNS answer: the agent's retry machinery recovers
		}
		_, _ = pc.WriteTo(buf[:n], clientAddr)
	}
}
