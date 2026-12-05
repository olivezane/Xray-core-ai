package tun

import (
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync/atomic"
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

// receiveBench builds the stack and one established connection that a full-size segment of the
// test's peer comes in on. It returns what takes the segments and how many were written as acks.
func receiveBench(b *testing.B) (*stack, *tcpConn, []byte, func() float64) {
	l := newLink()
	var acks atomic.Int64
	l.out = func([]byte) { acks.Add(1) }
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
	s.last.Store(c)
	p := &peer{src: f.src, dst: f.dst, seq: 1001, ack: c.sndNxt, window: 0xffff}
	packet := p.bytes(1001, tcpAck|tcpPsh, nil, make([]byte, 1448))
	seq := packet[len(packet)-1448-tcpHeaderSize+4:]
	var steps atomic.Int64
	return s, c, packet, func() float64 {
		binary.BigEndian.PutUint32(seq, uint32(1001+1448*steps.Add(1)-1448))
		return float64(acks.Load())
	}
}

// BenchmarkTCPReceiveOwned is the TUN inbound data path: a full-size segment of one connection
// comes in, the reader takes it and passes it on.
func BenchmarkTCPReceiveOwned(b *testing.B) {
	// drained: the reader takes every segment as it comes, which acks what no other segment did
	b.Run("drained", func(b *testing.B) {
		s, c, packet, next := receiveBench(b)
		b.SetBytes(int64(len(packet) - ipv4HeaderSize - tcpHeaderSize))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			next()
			s.Input(packet)
			mb, err := c.ReadMultiBuffer()
			if err != nil {
				b.Fatal(err)
			}
			buf.ReleaseMulti(mb)
		}
		b.ReportMetric(next()/float64(b.N), "acks/op")
		if n := next() / float64(b.N); b.N > 100 && n > 0.6 {
			b.Fatalf("%v acks per segment: an acknowledgment is not owed for every one", n)
		}
	})
	// batched: the reader waits for more than one, as it does when what it passed it on to is slower
	b.Run("batched", func(b *testing.B) {
		s, c, packet, next := receiveBench(b)
		var taken atomic.Int64
		go func() {
			for {
				mb, err := c.ReadMultiBuffer()
				if err != nil {
					return
				}
				for _, b := range mb {
					taken.Add(int64(b.Len()))
				}
				buf.ReleaseMulti(mb)
			}
		}()
		const batch, size = 64, 1448
		var sent int64
		b.SetBytes(size)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			next()
			s.Input(packet)
			sent += size
			if i%batch == batch-1 {
				for sent-taken.Load() >= batch*size {
					runtime.Gosched()
				}
			}
		}
		b.ReportMetric(next()/float64(b.N), "acks/op")
	})
}
