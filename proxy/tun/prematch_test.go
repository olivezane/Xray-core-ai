package tun

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// newPreMatchStack is newTestStack with an answer to what is refused
func newPreMatchStack(t *testing.T, l *link, handle func(net.Conn, net.Destination), preMatch func(src, dst net.Destination, payload []byte) (time.Duration, bool)) *stack {
	// nothing is read from the link before a test sends to it
	s := newTestStack(t, l, handle)
	s.preMatch, s.udp.preMatch = preMatch, preMatch
	return s
}

func refuseAfter(delay time.Duration) func(src, dst net.Destination, payload []byte) (time.Duration, bool) {
	return func(net.Destination, net.Destination, []byte) (time.Duration, bool) { return delay, true }
}

func never(t *testing.T) func(net.Conn, net.Destination) {
	return func(conn net.Conn, dest net.Destination) {
		t.Error("a refused connection was handed on: ", dest)
		conn.Close()
	}
}

// expectRefused takes the answer to a SYN of a port that is closed
func (p *peer) expectRefused(seq uint32) {
	p.t.Helper()
	if s := p.receive(); s.flags != tcpRst|tcpAck || s.ack != seq+1 {
		p.t.Fatal("not a refusal of the SYN: flags ", s.flags, ", ack ", s.ack)
	}
}

func TestTCPPreMatchRefuse(t *testing.T) {
	for _, test := range []struct{ src, dst string }{
		{"10.0.0.1:1234", "1.2.3.4:443"},
		{"[fd00::1]:1234", "[2001:db8::1]:443"},
	} {
		p, l := newPeer(t, test.src, test.dst)
		var asked atomic.Int32
		s := newPreMatchStack(t, l, never(t), func(src, dst net.Destination, payload []byte) (time.Duration, bool) {
			asked.Add(1)
			if src.NetAddr() != test.src || dst.NetAddr() != test.dst || dst.Network != net.Network_TCP || payload != nil {
				t.Error("asked about ", src, " to ", dst, " with ", payload)
			}
			return 0, true
		})
		p.send(p.seq, tcpSyn, nil, nil)
		p.expectRefused(p.seq)
		forgotten(t, s)
		// the next one is another connection
		p.send(p.seq+10, tcpSyn, nil, nil)
		p.expectRefused(p.seq + 10)
		forgotten(t, s)
		if n := asked.Load(); n != 2 {
			t.Fatal("asked ", n, " times about 2 connections")
		}
	}
}

func TestTCPPreMatchRefuseLater(t *testing.T) {
	const delay = 400 * time.Millisecond
	p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
	var asked atomic.Int32
	s := newPreMatchStack(t, l, never(t), func(net.Destination, net.Destination, []byte) (time.Duration, bool) {
		asked.Add(1)
		return delay, true
	})
	start := time.Now()
	p.send(p.seq, tcpSyn, nil, nil)
	p.silent(delay / 4)
	p.send(p.seq, tcpSyn, nil, nil)
	p.expectRefused(p.seq)
	if took := time.Since(start); took < delay {
		t.Fatal("refused after ", took)
	}
	forgotten(t, s)
	if n, declining := asked.Load(), s.declining.Load(); n != 1 || declining != 0 {
		t.Fatal("asked ", n, " times, still declining ", declining)
	}
	p.silent(200 * time.Millisecond)
}

// Whoever opens a connection may give it up while it waits to be refused.
func TestTCPPreMatchGivenUp(t *testing.T) {
	p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
	s := newPreMatchStack(t, l, never(t), refuseAfter(time.Hour))
	waiting := func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); s.declining.Load() != 1; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("declining ", s.declining.Load())
			}
		}
	}
	current := func() *tcpConn {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			return c
		}
		return nil
	}
	p.send(p.seq, tcpSyn, nil, nil)
	waiting()
	first := current()

	// a reset of someone who does not know the number does nothing
	p.send(p.seq+100, tcpRst, nil, nil)
	p.silent(50 * time.Millisecond)
	if current() != first {
		t.Fatal("ended by a reset that is not of the connection")
	}
	// another SYN on the same ports opens another
	p.send(p.seq+1000, tcpSyn, nil, nil)
	for deadline := time.Now().Add(5 * time.Second); current() == first || current() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first connection is still there")
		}
	}
	waiting()
	p.send(p.seq+1001, tcpRst, nil, nil)
	forgotten(t, s)
	if declining := s.declining.Load(); declining != 0 {
		t.Fatal("still declining ", declining)
	}
}

func TestTCPPreMatchLimit(t *testing.T) {
	p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
	s := newPreMatchStack(t, l, never(t), refuseAfter(time.Hour))
	s.declining.Store(tcpDeclining)
	p.send(p.seq, tcpSyn, nil, nil)
	p.expectRefused(p.seq)
	forgotten(t, s)
	if declining := s.declining.Load(); declining != tcpDeclining {
		t.Fatal("declining ", declining)
	}
}

func TestTCPPreMatchClose(t *testing.T) {
	p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
	asked := make(chan struct{})
	answer := make(chan struct{})
	s := newPreMatchStack(t, l, never(t), func(net.Destination, net.Destination, []byte) (time.Duration, bool) {
		close(asked)
		<-answer
		return 0, false
	})
	p.send(p.seq, tcpSyn, nil, nil)
	<-asked
	s.Close()
	forgotten(t, s)
	// the answer comes too late, and opens nothing
	close(answer)
	for len(p.sent) > 0 {
		<-p.sent
	}
	p.silent(100 * time.Millisecond)
	if n := s.opening.Load(); n != 0 {
		t.Fatal("opening ", n)
	}
}

func TestTCPPreMatchAllowed(t *testing.T) {
	conns := make(chan accepted, 1)
	p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
	// a packet of others is not held up by one that is being decided about
	hold := make(chan struct{})
	s := newPreMatchStack(t, l, accept(conns), func(_, dst net.Destination, _ []byte) (time.Duration, bool) {
		if dst.Network == net.Network_TCP {
			<-hold
		}
		return 0, false
	})
	p.send(p.seq, tcpSyn, nil, nil)
	p.udp(p.src, p.dst, "abc")
	udp := take(t, conns)
	read(t, udp.conn, "abc")
	udp.conn.(*udpConn).answered.Store(true)
	udp.conn.Close()
	p.silent(50 * time.Millisecond)
	close(hold)

	p.seq++
	answer := p.receive()
	if answer.flags != tcpSyn|tcpAck || answer.ack != p.seq {
		t.Fatal("not an answer to the SYN: flags ", answer.flags, ", ack ", answer.ack)
	}
	p.ack = answer.seq + 1
	p.send(p.seq, tcpAck, nil, nil)
	p.send(p.seq, tcpAck|tcpPsh, nil, []byte("hello"))
	a := take(t, conns)
	read(t, a.conn, "hello")
	a.conn.Close()
	p.send(p.seq, tcpRst, nil, nil)
	s.Close()
	forgotten(t, s)
}

func TestUDPPreMatch(t *testing.T) {
	flows := func(s *stack) int {
		s.udp.RLock()
		defer s.udp.RUnlock()
		return len(s.udp.udpConns)
	}
	unreachable := func(p *peer) {
		t.Helper()
		packet, ok := parsePacket(p.packet(), 0)
		if m := packet.payload; !ok || packet.proto != protoICMPv4 || m[0] != 3 || m[1] != 3 {
			t.Fatal("wrong message: ", packet)
		}
	}

	t.Run("at once", func(t *testing.T) {
		p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
		s := newPreMatchStack(t, l, never(t), func(src, dst net.Destination, payload []byte) (time.Duration, bool) {
			if src.NetAddr() != p.src.String() || dst.NetAddr() != p.dst.String() || dst.Network != net.Network_UDP || string(payload) != "abc" {
				t.Error("asked about ", src, " to ", dst, " with ", payload)
			}
			return 0, true
		})
		for range 2 {
			p.udp(p.src, p.dst, "abc")
			unreachable(p)
		}
		if n := flows(s); n != 0 {
			t.Fatal("flows left: ", n)
		}
	})

	t.Run("later", func(t *testing.T) {
		const delay = 300 * time.Millisecond
		p, l := newPeer(t, "10.0.0.1:1234", "1.2.3.4:443")
		var asked atomic.Int32
		newPreMatchStack(t, l, never(t), func(net.Destination, net.Destination, []byte) (time.Duration, bool) {
			asked.Add(1)
			return delay, true
		})
		start := time.Now()
		p.udp(p.src, p.dst, "abc")
		p.udp(p.src, p.dst, "def")
		unreachable(p)
		if took := time.Since(start); took < delay {
			t.Fatal("refused after ", took)
		}
		if n := asked.Load(); n != 1 {
			t.Fatal("asked ", n, " times about one flow")
		}
	})

	t.Run("closed while it waits", func(t *testing.T) {
		done := make(chan struct{})
		u := newUdpConnectionHandler(never(t), nil)
		u.preMatch = refuseAfter(time.Hour)
		conn := &udpConn{handler: u, queue: newPacketQueue(1), src: net.UDPDestination(net.LocalHostIP, 1), dst: net.UDPDestination(net.LocalHostIP, 2)}
		u.udpConns[conn.src] = conn
		go func() {
			u.decide(conn, nil)
			close(done)
		}()
		u.closeAll()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the flow outlives the stack")
		}
	})
}

type preMatchingHandler struct {
	handler
	preMatch func(src, dst net.Destination, payload []byte) (time.Duration, bool)
}

func (h preMatchingHandler) PreMatch(src, dst net.Destination, payload []byte) (time.Duration, bool) {
	return h.preMatch(src, dst, payload)
}

func TestNewStackPreMatch(t *testing.T) {
	made, _ := NewStack(context.Background(), StackOptions{Tun: newLink(), MTU: testMTU}, handler(echo))
	if s := made.(*stack); s.preMatch != nil || s.udp.preMatch != nil {
		t.Fatal("asks a handler that does not answer")
	}
	made, _ = NewStack(context.Background(), StackOptions{Tun: newLink(), MTU: testMTU}, preMatchingHandler{handler(echo), refuseAfter(0)})
	if s := made.(*stack); s.preMatch == nil || s.udp.preMatch == nil {
		t.Fatal("does not ask the handler")
	}
}

type preMatchingDispatcher struct {
	testDispatcher
	ctx     context.Context
	dest    net.Destination
	payload []byte
}

var _ routing.PreMatcher = (*preMatchingDispatcher)(nil)

func (d *preMatchingDispatcher) PreMatch(ctx context.Context, dest net.Destination, payload []byte) (time.Duration, bool) {
	d.ctx, d.dest, d.payload = ctx, dest, payload
	return time.Second, true
}

func TestHandlerPreMatch(t *testing.T) {
	src, dst := net.UDPDestination(net.ParseAddress("10.0.0.2"), 1234), net.UDPDestination(net.LocalHostIP, 443)
	d := new(preMatchingDispatcher)
	h := &Handler{ctx: context.Background(), config: &Config{UserLevel: 3}, dispatcher: d, tag: "tun-in", sniffingRequest: session.SniffingRequest{Enabled: true}}
	if delay, refused := h.PreMatch(src, dst, []byte("abc")); delay != time.Second || !refused {
		t.Fatal("not what the dispatcher says: ", delay, refused)
	}
	inbound, content := session.InboundFromContext(d.ctx), session.ContentFromContext(d.ctx)
	if d.dest != dst || string(d.payload) != "abc" || inbound.Source != src || inbound.Tag != "tun-in" || inbound.User.Level != 3 || !content.SniffingRequest.Enabled {
		t.Fatal("wrong connection: ", d.dest, inbound, content)
	}

	// the admission is not gone around, and not asked twice
	admit := func(net.Destination, net.Destination) bool {
		t.Error("asked for admission")
		return true
	}
	h.SetFlowAdmission(admit)
	if _, refused := h.PreMatch(src, dst, nil); refused {
		t.Fatal("refused before the admission")
	}
	h.SetFlowAdmission(nil)
	h.dispatcher = new(testDispatcher)
	if _, refused := h.PreMatch(src, dst, nil); refused {
		t.Fatal("refused without a dispatcher that knows")
	}
}
