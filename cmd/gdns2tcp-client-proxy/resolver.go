package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const retryBackoff = 250 * time.Millisecond

type txtResolver struct {
	rtt             queryRTTEstimator
	budgetMu        sync.Mutex
	responseBudget  int
	budgetSuccesses int
	server          string
	port            string
	retries         int
	useTCP          bool
	timeout         time.Duration
	pool            *udpPool
	tcpPool         *tcpPool
	// metrics collects operational counters (A3); nil in unit tests and
	// every method on it is nil-safe.
	metrics *agentMetrics
	// hostPort is the pre-joined server:port, computed once at construction
	// to avoid net.JoinHostPort allocations on the fallback exchange paths.
	hostPort string
	// hedgeHostPort is the optional -ds2 target for delayed duplicate
	// queries (empty = duplicate against the primary server). Hedge pools
	// mirror the primary transport so a hedge costs one round-trip, not a
	// fresh dial.
	hedgeHostPort string
	hedgePool     *udpPool
	hedgeTCPPool  *tcpPool
}

func newTxtResolver(cfg config) *txtResolver {
	// Trim once at construction — cfg values come from flag.String and may
	// contain trailing whitespace on some platforms. Doing this per query
	// (as queryOnce did previously) is O(n) waste on the hot path.
	server := strings.TrimSpace(cfg.dnsServer)
	port := strings.TrimSpace(cfg.dnsPort)
	r := &txtResolver{
		server:   server,
		port:     port,
		retries:  cfg.retries,
		useTCP:   cfg.tcp,
		timeout:  5 * time.Second,
		metrics:  cfg.metrics,
		hostPort: net.JoinHostPort(server, port),
	}
	addr := r.hostPort
	// TCP fan-out: -tcp-pool overrides, otherwise the auto default
	// (tcpPoolConns, sized to the default axchg worker count). Each socket
	// multiplexes concurrent exchanges over ONE TCP stream, and a
	// retransmit stall co-queues everyone on that socket — fewer sockets
	// than workers means visible HoL under loss.
	tcpPoolSize := cfg.tcpPoolSize
	if tcpPoolSize <= 0 {
		tcpPoolSize = tcpPoolConns
	}
	if cfg.tcp {
		// Lazy-dial inside tcpPool: connections aren't opened until first
		// exchange. This keeps newTxtResolver cheap and lets startup proceed
		// even if the DNS server isn't reachable yet.
		r.tcpPool = newTCPPoolSized(addr, tcpPoolSize)
	} else {
		if p, err := newUDPPool(addr); err == nil {
			r.pool = p
		}
	}
	if hedgeAddr := net.JoinHostPort(strings.TrimSpace(cfg.dnsServer2), strings.TrimSpace(cfg.dnsPort2)); strings.TrimSpace(cfg.dnsServer2) != "" {
		r.hedgeHostPort = hedgeAddr
		if cfg.tcp {
			r.hedgeTCPPool = newTCPPoolSized(hedgeAddr, tcpPoolSize)
		} else if p, err := newUDPPool(hedgeAddr); err == nil {
			r.hedgePool = p
		}
	}
	return r
}

func (r *txtResolver) close() {
	if r == nil {
		return
	}
	if r.pool != nil {
		r.pool.close()
	}
	if r.tcpPool != nil {
		r.tcpPool.close()
	}
	if r.hedgePool != nil {
		r.hedgePool.close()
	}
	if r.hedgeTCPPool != nil {
		r.hedgeTCPPool.close()
	}
}

func (r *txtResolver) query(name string) (string, error) {
	return r.queryNames([]string{name})
}

func (r *txtResolver) queryNames(names []string) (string, error) {
	return r.queryNamesUntil(names, time.Time{})
}

func (r *txtResolver) queryNamesUntil(names []string, deadline time.Time) (string, error) {
	segs, err := r.queryStringsNamesUntil(names, deadline)
	if err != nil {
		return "", err
	}
	return strings.Join(segs, ""), nil
}

// queryStringsNoRetry skips the resolver's retry loop. axchg owns retries in
// main.go so it can keep the exact nonce and arguments while changing only the
// shard suffix; the server response cache makes that ambiguous retry safe.
func (r *txtResolver) queryStringsNoRetry(name string) ([]string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("empty DNS query name")
	}
	return r.queryOnce(name)
}

func (r *txtResolver) queryStrings(name string) ([]string, error) {
	return r.queryStringsNames([]string{name})
}

func (r *txtResolver) queryStringsNames(names []string) ([]string, error) {
	return r.queryStringsNamesUntil(names, time.Time{})
}

func (r *txtResolver) queryStringsNamesUntil(names []string, deadline time.Time) ([]string, error) {
	if len(names) == 0 || strings.TrimSpace(names[0]) == "" {
		return nil, errors.New("empty DNS query name")
	}
	retries := r.retries
	if retries < 1 {
		retries = 1
	}
	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		timeout := r.timeout
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, context.DeadlineExceeded
			}
			if timeout <= 0 || timeout > remaining {
				timeout = remaining
			}
		}
		name := names[(attempt-1)%len(names)]
		segs, err := r.queryOnceTimeout(name, timeout)
		if err == nil {
			return segs, nil
		}
		// A permanently closed pool cannot recover during retry backoff.
		if isFatalAxchgError(err) {
			return nil, err
		}
		lastErr = err
		if attempt < retries {
			delay := time.Duration(attempt) * retryBackoff
			if !deadline.IsZero() {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return nil, context.DeadlineExceeded
				}
				if delay > remaining {
					delay = remaining
				}
			}
			time.Sleep(delay)
		}
	}
	return nil, lastErr
}

func (r *txtResolver) queryOnce(name string) ([]string, error) {
	return r.queryOnceTimeout(name, r.timeout)
}

func (r *txtResolver) queryOnceTimeout(name string, timeout time.Duration) ([]string, error) {
	_, segments, err := r.queryResponseTimeoutCancel(name, nil, timeout, nil)
	return segments, err
}

// probeAuthoritative sends one ordinary protocol query and inspects AA in the
// validated response. Recursive resolvers clear AA in replies to their
// clients; the gdns2tcp authoritative endpoint sets it. The result controls
// worker fan-out so a system/public resolver is not flooded like a direct
// server connection.
func (r *txtResolver) probeAuthoritative(name string) (bool, error) {
	resp, segments, err := r.queryResponseTimeoutCancel(name, nil, r.timeout, nil)
	if err != nil {
		return false, err
	}
	authoritative := resp[2]&0x04 != 0
	if authoritative && !validProbePayload(segments) {
		return false, fmt.Errorf("unexpected authoritative probe response %q", strings.Join(segments, ""))
	}
	return authoritative, nil
}

// exchangeName performs one raw DNS exchange and returns both the response
// and the transaction ID assigned by the selected pool. Query parsing stays
// in the caller so startup can inspect header metadata without duplicating
// the hot-path transport selection.
func (r *txtResolver) exchangeName(name string) ([]byte, uint16, error) {
	return r.exchangeNameTimeout(name, r.timeout)
}

func (r *txtResolver) exchangeNameTimeout(name string, timeout time.Duration) ([]byte, uint16, error) {
	return r.exchangeNameTimeoutCancel(name, nil, timeout, nil)
}
func (r *txtResolver) exchangeNameTimeoutCancel(name string, extra [][]byte, timeout time.Duration, cancel <-chan struct{}) ([]byte, uint16, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// r.server was trimmed at construction — a plain length check suffices
	// and avoids O(n) TrimSpace on every query.
	if r.server == "" {
		return nil, 0, errors.New("dns-server is required")
	}
	return r.exchangeNameVia(name, extra, r.hostPort, r.tcpPool, r.pool, timeout, cancel)
}

// exchangeNameHedgeTimeoutCancel runs the same query against the hedge
// target (-ds2 pools when configured, otherwise the primary pools — a
// duplicate that survives random loss). Each attempt gets its own DNS
// transaction ID, so late answers match their own waiter and are dropped
// cleanly after the winner returns.
func (r *txtResolver) exchangeNameHedgeTimeoutCancel(name string, extra [][]byte, timeout time.Duration, cancel <-chan struct{}) ([]byte, uint16, error) {
	if r.hedgeHostPort != "" {
		return r.exchangeNameVia(name, extra, r.hedgeHostPort, r.hedgeTCPPool, r.hedgePool, timeout, cancel)
	}
	return r.exchangeNameVia(name, extra, r.hostPort, r.tcpPool, r.pool, timeout, cancel)
}

// exchangeNameVia performs one raw DNS exchange. `extra` carries the C1
// ADDITIONAL-section uplink bundle (nil = plain query): every presentation
// of an exchange — primary, hedge, transport retry — sends the SAME framed
// ciphertexts, which is what keeps a retried awrite run idempotent.
func (r *txtResolver) exchangeNameVia(name string, extra [][]byte, hostPort string, tpool *tcpPool, upool *udpPool, timeout time.Duration, cancel <-chan struct{}) ([]byte, uint16, error) {
	// ID=0 is fine on pool paths — reserveDNSIDLocked overwrites q[0:2]
	// with a per-conn counter. Only the fallback exchangeTCP/exchangeUDP
	// paths need a real random ID; we set one there.
	qbufPtr := getDNSQueryBuf()
	defer putDNSQueryBuf(qbufPtr)
	q, err := buildTXTQueryExtraInto(*qbufPtr, name, 0, extra)
	if err != nil {
		return nil, 0, err
	}
	*qbufPtr = q
	var resp []byte
	switch {
	case r.useTCP && tpool != nil:
		if cancel == nil {
			resp, err = tpool.exchange(q, timeout)
		} else {
			idx := int(tpool.next.Add(1)-1) % len(tpool.conns)
			resp, err = tpool.conns[idx].exchangeCancel(q, timeout, cancel)
		}
	case r.useTCP:
		binary.BigEndian.PutUint16(q[:2], randomDNSID())
		resp, err = exchangeTCP(hostPort, q, timeout)
	case upool != nil:
		idx := int(upool.next.Add(1)-1) % len(upool.conns)
		resp, err = upool.conns[idx].exchangeCancel(q, timeout, cancel)
	default:
		binary.BigEndian.PutUint16(q[:2], randomDNSID())
		resp, err = exchangeUDP(hostPort, q, timeout)
	}
	if err != nil {
		return nil, 0, err
	}
	return resp, binary.BigEndian.Uint16(q[:2]), nil
}

func (r *txtResolver) queryStringsNoRetryCancel(name string, extra [][]byte, cancel <-chan struct{}) ([]string, error) {
	select {
	case <-cancel:
		return nil, context.Canceled
	default:
	}
	_, segments, err := r.queryResponseTimeoutCancel(name, extra, r.timeout, cancel)
	return segments, err
}
