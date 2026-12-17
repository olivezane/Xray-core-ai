package tailscale

import (
	"context"
	"errors"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// echoUDP runs a UDP echo server on loopback that prefixes each reply with tag.
func echoUDP(t *testing.T, tag string) net.Destination {
	t.Helper()
	pc, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte(tag), b[:n]...), addr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
}

func readPacket(t *testing.T, s *udpSession) *buf.Buffer {
	t.Helper()
	got := make(chan buf.MultiBuffer, 1)
	go func() {
		mb, _ := s.ReadMultiBuffer()
		got <- mb
	}()
	select {
	case mb := <-got:
		if len(mb) != 1 {
			t.Fatalf("got %d buffers", len(mb))
		}
		return mb[0]
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
		return nil
	}
}

func packet(payload string, dest *net.Destination) buf.MultiBuffer {
	b := buf.FromBytes([]byte(payload))
	b.UDP = dest
	return buf.MultiBuffer{b}
}

func TestUDPSessionDestinations(t *testing.T) {
	a := echoUDP(t, "a:")
	b := echoUDP(t, "b:")
	refused := net.UDPDestination(net.DomainAddress("unreachable.invalid"), 53)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newUDPSession(ctx, a, func(ctx context.Context, dest net.Destination) (net.Conn, error) {
		if dest == refused {
			return nil, errors.New("refused")
		}
		var d stdnet.Dialer
		return d.DialContext(ctx, "udp", dest.NetAddr())
	})
	defer s.Close()

	// A packet without a destination goes to the target of the session.
	if err := s.WriteMultiBuffer(packet("1", nil)); err != nil {
		t.Fatal(err)
	}
	r := readPacket(t, s)
	if string(r.Bytes()) != "a:1" || *r.UDP != a {
		t.Fatalf("got %q from %v", r.Bytes(), r.UDP)
	}

	// A packet that names another destination opens a socket of its own, and
	// its reply comes back marked with that destination.
	if err := s.WriteMultiBuffer(packet("2", &b)); err != nil {
		t.Fatal(err)
	}
	r = readPacket(t, s)
	if string(r.Bytes()) != "b:2" || *r.UDP != b {
		t.Fatalf("got %q from %v", r.Bytes(), r.UDP)
	}

	// A destination that cannot be reached drops its packet and nothing else.
	if err := s.WriteMultiBuffer(packet("3", &refused)); err != nil {
		t.Fatalf("an unreachable destination ended the session: %v", err)
	}
	if err := s.WriteMultiBuffer(packet("4", &a)); err != nil {
		t.Fatal(err)
	}
	r = readPacket(t, s)
	if string(r.Bytes()) != "a:4" {
		t.Fatalf("got %q", r.Bytes())
	}
	if n := len(s.conns); n != 2 {
		t.Fatalf("%d sockets, want 2", n)
	}

	s.Close()
	if err := s.WriteMultiBuffer(packet("5", nil)); err != errSessionClosed {
		t.Fatalf("write after close: %v", err)
	}
	if _, err := s.ReadMultiBuffer(); err == nil {
		t.Fatal("read after close succeeded")
	}
}
