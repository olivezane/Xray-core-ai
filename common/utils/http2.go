package utils

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

// H2PriorKnowledge returns the Protocols that make an http.Transport speak
// HTTP/2 with prior knowledge on the conns its DialTLSContext returns, as
// x/net/http2.Transport did.
//
// net/http reads the ALPN result only from a conn whose ConnectionState
// returns a crypto/tls.ConnectionState. A uTLS or REALITY conn returns its own
// state type, so net/http sees no TLS state. With HTTP/1 left out, it then
// treats the conn as HTTP/2 right away, with no ALPN check and no HTTP/1.1
// fallback. ("Unencrypted" only means that net/http did not do the TLS itself.)
//
// Keep the request URL https: for an http URL the Transport would dial
// through its own DialContext instead.
func H2PriorKnowledge() *http.Protocols {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return p
}

// H2Transport is an HTTP/2-only http.RoundTripper on net/http. It behaves
// the way x/net/http2.Transport (a wrapper around net/http since Go 1.27)
// behaves with a custom DialTLSContext:
//
//   - Every conn speaks HTTP/2 with prior knowledge, whatever made it: no ALPN
//     check and no HTTP/1.1 fallback, even on a crypto/tls conn.
//   - Requests that need a new conn to the same address at the same time share
//     one dial. A plain http.Transport dials once per request and closes the
//     conns it does not need, which puts extra handshakes on the wire.
//   - Requests for http URLs fail instead of being dialed outside DialTLSContext.
//
// Set the fields before the first request; later changes are ignored.
//
// The dial sharing follows golang.org/x/net/http2 (transport_wrap.go,
// Copyright 2026 The Go Authors, BSD-3-Clause).
type H2Transport struct {
	// DialTLSContext dials addr and returns a conn ready for HTTP/2 frames:
	// TLS done (or done on the first write), or a cleartext conn for h2c.
	DialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// IdleConnTimeout closes a conn after it has had no open streams for
	// this long. Zero means no limit.
	IdleConnTimeout time.Duration

	// SendPingTimeout sends a PING to check the conn after no frame has
	// arrived for this long (x/net's ReadIdleTimeout). Zero turns it off.
	SendPingTimeout time.Duration

	initOnce sync.Once
	t        *http.Transport

	dialMu sync.Mutex
	dials  map[string]*h2DialState
}

// RoundTrip implements http.RoundTripper.
func (t *H2Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t1 := t.init()
	if req.URL.Scheme == "http" {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("http2: unencrypted HTTP/2 not enabled")
	}

	// net/http passes the request context (values only) to the dial, so the
	// dial can see this request's state. GotConn tells a waiting dial that
	// this request has a conn and the dial is no longer needed.
	rt := &h2RoundTripState{}
	defer rt.roundTripDone()
	ctx := context.WithValue(req.Context(), h2RoundTripKey{}, rt)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { rt.gotConn() },
	})
	return t1.RoundTrip(req.WithContext(ctx))
}

// CloseIdleConnections closes the conns that have no open streams.
func (t *H2Transport) CloseIdleConnections() {
	t.init().CloseIdleConnections()
}

func (t *H2Transport) init() *http.Transport {
	t.initOnce.Do(func() {
		t.t = &http.Transport{
			Protocols:       H2PriorKnowledge(),
			IdleConnTimeout: t.IdleConnTimeout,
			HTTP2:           &http.HTTP2Config{SendPingTimeout: t.SendPingTimeout},
			DialTLSContext:  t.dialForRoundTrip,
		}
	})
	return t.t
}

// h2PriorKnowledgeConn hides a crypto/tls conn's ConnectionState, so that
// net/http uses HTTP/2 on it without looking at ALPN, as it does for uTLS.
type h2PriorKnowledgeConn struct {
	net.Conn
}

type h2RoundTripKey struct{}

// h2RoundTripState is the dial state of one RoundTrip.
type h2RoundTripState struct {
	mu       sync.Mutex
	rtdone   bool          // set when RoundTrip returns
	rtdonec  chan struct{} // closed when RoundTrip returns
	gotconnc chan struct{} // closed when the GotConn hook runs
}

// h2DialState is a dial in progress to one address.
type h2DialState struct {
	dialc   chan struct{} // closed when the dial returns
	dialErr error         // set before dialc is closed
	rtdonec chan struct{} // closed when the RoundTrip that started the dial returns
}

// startDial reports done=true if the RoundTrip has already returned.
func (rt *h2RoundTripState) startDial() (gotconnc chan struct{}, done bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.rtdone {
		return nil, true
	}
	if rt.rtdonec == nil {
		rt.rtdonec = make(chan struct{})
	}
	rt.gotconnc = make(chan struct{})
	return rt.gotconnc, false
}

// gotConn runs when RoundTrip gets a conn, possibly more than once if
// net/http retries the request.
func (rt *h2RoundTripState) gotConn() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.gotconnc != nil {
		close(rt.gotconnc)
		rt.gotconnc = nil
	}
}

func (rt *h2RoundTripState) roundTripDone() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.rtdone = true
	if rt.rtdonec != nil {
		close(rt.rtdonec)
	}
}

var errH2DialAbandoned = errors.New("http2: abandoned coalesced dial")

const h2DialRetryTimeout = 50 * time.Millisecond

// dialForRoundTrip is the DialTLSContext of the inner http.Transport.
//
// The first dial to an address dials for real. A dial that starts while it
// runs waits for it: once the first dial's conn is in the pool, net/http hands
// it to the waiting request and that request's dial gives up. If no conn
// arrives shortly after the first dial and its RoundTrip both finished (the
// conn was bad, say), the waiting dial starts over.
func (t *H2Transport) dialForRoundTrip(ctx context.Context, network, address string) (net.Conn, error) {
	rt, _ := ctx.Value(h2RoundTripKey{}).(*h2RoundTripState)
	if rt == nil {
		// Not started by RoundTrip: nothing to share the dial with.
		return t.dial(ctx, network, address)
	}
	gotconnc, rtdone := rt.startDial()
	if rtdone {
		return nil, errH2DialAbandoned
	}

	var state *h2DialState
	for {
		t.dialMu.Lock()
		if t.dials == nil {
			t.dials = make(map[string]*h2DialState)
		}
		leader := t.dials[address]
		if leader == nil {
			state = &h2DialState{
				dialc:   make(chan struct{}),
				rtdonec: rt.rtdonec,
			}
			t.dials[address] = state
		}
		t.dialMu.Unlock()
		if leader == nil {
			break
		}

		var (
			done          = false
			leaderdialc   = leader.dialc
			leaderrtdonec = leader.rtdonec
			timerc        <-chan time.Time
		)
		for !done {
			if leaderdialc == nil && leaderrtdonec == nil && timerc == nil {
				// The first dial and its RoundTrip are done. Our request is
				// probably about to get that conn; if not, dial again.
				timerc = time.After(h2DialRetryTimeout)
			}
			select {
			case <-leaderdialc:
				if leader.dialErr != nil {
					return nil, leader.dialErr
				}
				leaderdialc = nil
			case <-leaderrtdonec:
				leaderrtdonec = nil
			case <-timerc:
				done = true
			case <-rt.rtdonec:
				return nil, errH2DialAbandoned
			case <-gotconnc:
				return nil, errH2DialAbandoned
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	nc, err := t.dial(ctx, network, address)

	t.dialMu.Lock()
	delete(t.dials, address)
	t.dialMu.Unlock()
	state.dialErr = err
	close(state.dialc)

	return nc, err
}

func (t *H2Transport) dial(ctx context.Context, network, address string) (net.Conn, error) {
	nc, err := t.DialTLSContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return h2PriorKnowledgeConn{nc}, nil
}
