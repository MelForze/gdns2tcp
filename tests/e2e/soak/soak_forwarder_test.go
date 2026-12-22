package soak

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// soakForwarder is the deterministic local DNS stub that sits between the
// agent and the gdns2tcp server — the class of intermediary mirrored by the
// "fake resolver" tests in cmd/gdns2tcp-client/download_adaptive_test.go.
// It runs as its OWN operating-system process so chaos can SIGKILL it for
// real (case a) or turn it into a silent blackhole over its control pipe
// (case b) without touching the test binary.
//
// Wire mechanics: per client source address it holds one upstream UDP
// socket to the real server and relays datagrams both ways verbatim
// (transport-blind DNS relay; message IDs and payload bytes pass through
// unchanged). Mode "drop" reads and discards everything in both
// directions — the stub stays alive but stops answering entirely.
type soakForwarder struct {
	t            *testing.T
	listenPort   int
	upstreamPort int
	logs         *logSpy

	mu    sync.Mutex
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

// TestSoakDNSForwarderHelperProcess is the re-exec'd forwarder process.
// It relays until stdin closes or "quit" arrives; "pass"/"drop" switch the
// blackhole mode. Spawned via startSoakForwarder; skipped in normal runs.
func TestSoakDNSForwarderHelperProcess(t *testing.T) {
	if os.Getenv(soakForwarderEnv) != "1" {
		t.Skip("forwarder helper process; only runs when spawned by startSoakForwarder")
	}
	listen := os.Getenv(soakForwarderList)
	upstream := os.Getenv(soakForwarderUpstr)
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fwd-helper: listen %s: %v\n", listen, err)
		os.Exit(2)
	}
	f := &fwdCore{conn: pc, upstream: upstream} // mode zero == atomicModePass
	go f.serve()
	go f.pruneLoop()
	fmt.Fprintf(os.Stdout, "fwd-helper: relaying %s -> %s\n", listen, upstream)

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		switch strings.TrimSpace(sc.Text()) {
		case "pass":
			f.setMode(atomicModePass)
			fmt.Fprintf(os.Stdout, "fwd-helper: mode=pass\n")
		case "drop":
			f.setMode(atomicModeDrop)
			fmt.Fprintf(os.Stdout, "fwd-helper: mode=drop\n")
		case "quit":
			os.Exit(0)
		}
	}
	os.Exit(0)
}

const (
	atomicModePass = iota
	atomicModeDrop
)

// fwdCore is the relay state shared by the helper's goroutines.
type fwdCore struct {
	conn     net.PacketConn
	upstream string

	mode        atomic.Int32 // atomicModePass | atomicModeDrop
	mu          sync.Mutex
	peers       map[string]*fwdPeer
	relayedUp   atomic.Int64
	relayedDown atomic.Int64
}

func (f *fwdCore) setMode(m int32) { f.mode.Store(m) }
func (f *fwdCore) getMode() int32  { return f.mode.Load() }

type fwdPeer struct {
	up   *net.UDPConn
	peer net.Addr
	last time.Time
}

func (f *fwdCore) serve() {
	buf := make([]byte, 65535)
	for {
		n, client, err := f.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if f.getMode() == atomicModeDrop {
			continue // blackhole: swallow the query
		}
		p := f.lookup(client)
		if p == nil {
			continue
		}
		_ = p.up.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := p.up.Write(buf[:n]); err == nil {
			f.relayedUp.Add(1)
		}
	}
}

func (f *fwdCore) lookup(client net.Addr) *fwdPeer {
	key := client.String()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peers == nil {
		f.peers = map[string]*fwdPeer{}
	}
	if p, ok := f.peers[key]; ok {
		p.last = time.Now()
		return p
	}
	up, err := net.Dial("udp", f.upstream)
	if err != nil {
		return nil
	}
	uc := up.(*net.UDPConn)
	p := &fwdPeer{up: uc, peer: client, last: time.Now()}
	f.peers[key] = p
	go f.pumpDown(p)
	return p
}

// pumpDown relays upstream answers back to the owning client.
func (f *fwdCore) pumpDown(p *fwdPeer) {
	buf := make([]byte, 65535)
	for {
		n, err := p.up.Read(buf)
		if err != nil {
			return
		}
		if f.getMode() == atomicModeDrop {
			continue // blackhole: swallow the answer
		}
		if _, err := f.conn.WriteTo(buf[:n], p.peer); err == nil {
			f.relayedDown.Add(1)
		}
	}
}

// pruneLoop drops idle per-client upstream sockets (inferior to nothing;
// this stub only lives for one test at a time).
func (f *fwdCore) pruneLoop() {
	for range time.Tick(20 * time.Second) {
		f.mu.Lock()
		for k, p := range f.peers {
			if time.Since(p.last) > 60*time.Second {
				_ = p.up.Close()
				delete(f.peers, k)
			}
		}
		f.mu.Unlock()
	}
}

// startSoakForwarder spawns the forwarder helper process and waits until
// the DNS path through it answers. Owned by t's cleanup even after SIGKILL
// + restart cycles.
func startSoakForwarder(t *testing.T, listenPort, upstreamPort int) *soakForwarder {
	t.Helper()
	f := &soakForwarder{
		t:            t,
		listenPort:   listenPort,
		upstreamPort: upstreamPort,
		logs:         &logSpy{},
	}
	f.spawn()
	t.Cleanup(func() { f.kill9() })
	return f
}

func (f *soakForwarder) spawn() {
	t := f.t
	cmd := exec.Command(os.Args[0], "-test.run=^TestSoakDNSForwarderHelperProcess$", "-test.timeout=30m")
	cmd.Env = append(os.Environ(),
		soakForwarderEnv+"=1",
		fmt.Sprintf("%s=127.0.0.1:%d", soakForwarderList, f.listenPort),
		fmt.Sprintf("%s=127.0.0.1:%d", soakForwarderUpstr, f.upstreamPort),
	)
	cmd.Stdout = f.logs
	cmd.Stderr = f.logs
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("forwarder stdin: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start forwarder helper: %v", err)
	}
	f.mu.Lock()
	f.cmd = cmd
	f.stdin = stdin
	f.mu.Unlock()
}

// setMode flips the stub between "pass" and "drop" (blackhole) modes.
func (f *soakForwarder) setMode(mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stdin == nil {
		f.t.Fatal("forwarder not running")
	}
	if _, err := io.WriteString(f.stdin, mode+"\n"); err != nil {
		f.t.Fatalf("forwarder control: %v", err)
	}
}

// kill9 SIGKILLs the forwarder process — the chaos-(a) "dead forwarder"
// with no cleanup, no goodbye, and its UDP port vanishing from under the
// agent.
func (f *soakForwarder) kill9() {
	f.mu.Lock()
	cmd := f.cmd
	stdin := f.stdin
	f.cmd = nil
	f.stdin = nil
	f.mu.Unlock()
	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

// revive kills (if still up) and brings the stub back on the SAME port.
func (f *soakForwarder) revive() {
	f.kill9()
	f.spawn()
}

// pid returns the current helper pid (0 when down).
func (f *soakForwarder) pid() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cmd == nil || f.cmd.Process == nil {
		return 0
	}
	return f.cmd.Process.Pid
}
