package tun

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

var sinkConn *tcpConn

// BenchmarkConnLookup is what handleTCP pays to find the connection of a segment: the map is
// 16 bytes of addresses hashed under the lock of the stack, the last one is a load and a compare.
func BenchmarkConnLookup(b *testing.B) {
	f := flow{src: netip.MustParseAddrPort("10.0.0.2:1234"), dst: netip.MustParseAddrPort("10.0.0.1:80")}
	s := &stack{conns: make(map[flow]*tcpConn)}
	c := &tcpConn{flow: f}
	s.conns[f] = c
	s.last.Store(c)
	b.Run("map", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			s.mu.Lock()
			found := s.conns[f]
			s.mu.Unlock()
			if found != nil {
				sinkConn = found
			}
		}
	})
	b.Run("last", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			found := s.last.Load()
			if found == nil || found.flow != f {
				s.mu.Lock()
				found = s.conns[f]
				s.mu.Unlock()
			}
			if found != nil {
				sinkConn = found
			}
		}
	})
}

// BenchmarkTCPReceiveOwned feeds in-order full-size segments of one established connection
// through Stack.Input, with a reader draining what arrives. It is the TUN inbound data path.
func BenchmarkTCPReceiveOwned(b *testing.B) {
	l := newLink()
	l.out = func([]byte) {}
	s := &stack{
		ctx:     context.Background(),
		tun:     l,
		mtu:     testMTU,
		window:  1 << 20,
		conns:   make(map[flow]*tcpConn),
		sockets: make(map[netip.AddrPort]*udpSocket),
	}
	f := flow{src: netip.MustParseAddrPort("10.0.0.2:1234"), dst: netip.MustParseAddrPort("10.0.0.1:80")}
	c := newTCPConn(s, f)
	c.synchronize(segment{seq: 1000, window: 0xffff})
	c.established = true
	c.rcvNxt, c.rcvAcked = 1001, 1001
	c.sndWnd = 0xffff
	s.conns[f] = c
	go func() {
		for {
			mb, err := c.ReadMultiBuffer()
			if err != nil {
				return
			}
			buf.ReleaseMulti(mb)
		}
	}()
	payload := make([]byte, 1448)
	p := &peer{src: f.src, dst: f.dst, seq: 1001, ack: c.sndNxt, window: 0xffff}
	packet := p.bytes(1001, tcpAck|tcpPsh, nil, payload)
	seq := packet[len(packet)-len(payload)-tcpHeaderSize+4:]
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint32(seq, p.seq)
		s.Input(packet)
		p.seq += uint32(len(payload))
	}
}
