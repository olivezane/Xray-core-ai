package tun

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// queueLink is a tun for benchmarks: what is written to it waits in a queue that its reader takes as a whole,
// so that the stacks and not the link are measured
type queueLink struct {
	mu      sync.Mutex
	queue   [][]byte
	taken   [][]byte
	ready   chan struct{}
	done    chan struct{}
	once    sync.Once
	other   *queueLink
	segment bool
}

func newQueueLink() *queueLink {
	return &queueLink{ready: make(chan struct{}, 1), done: make(chan struct{})}
}

func (l *queueLink) Start() error          { return nil }
func (l *queueLink) Name() (string, error) { return "bench", nil }
func (l *queueLink) Index() (int, error)   { return 1, nil }
func (l *queueLink) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *queueLink) next() ([]byte, error) {
	for len(l.taken) == 0 {
		l.mu.Lock()
		l.taken, l.queue = l.queue, l.taken[:0]
		l.mu.Unlock()
		if len(l.taken) != 0 {
			break
		}
		select {
		case <-l.ready:
		case <-l.done:
			return nil, io.EOF
		}
	}
	p := l.taken[0]
	l.taken = l.taken[1:]
	return p, nil
}

func (l *queueLink) ReadPacket(b []byte) ([]byte, error) {
	p, err := l.next()
	if err != nil {
		return nil, err
	}
	return b[packetRoom : packetRoom+copy(b[packetRoom:], p)], nil
}

func (l *queueLink) WritePacket(header, payload []byte) error {
	o := l.other
	p := append(append(make([]byte, 0, len(header)+len(payload)), header...), payload...)
	o.mu.Lock()
	o.queue = append(o.queue, p)
	o.mu.Unlock()
	select {
	case o.ready <- struct{}{}:
	default:
	}
	return nil
}

// queueLinks returns n queues on each side, what is written to one of them is read from the other side's of
// the same number, as the system does with a flow that was last written to that queue
func queueLinks(n int) (near, far []queue) {
	for range n {
		a, b := newQueueLink(), newQueueLink()
		a.other, b.other = b, a
		near, far = append(near, a), append(far, b)
	}
	return near, far
}

// BenchmarkTCPThroughput sends b.N bytes through two stacks that face each other, over conns connections at once
func BenchmarkTCPThroughput(b *testing.B) {
	for _, test := range []struct{ conns, queues int }{{1, 1}, {16, 1}, {256, 1}, {16, 4}, {256, 4}} {
		conns := test.conns
		b.Run(fmt.Sprint("conns=", conns, ",queues=", test.queues), func(b *testing.B) {
			near, far := queueLinks(test.queues)
			var received sync.WaitGroup
			server := &stack{ctx: context.Background(), queues: far, mtu: testMTU, window: tcpWindow, conns: make(map[flow]*tcpConn), sockets: make(map[netip.AddrPort]*udpSocket)}
			server.handle = func(conn net.Conn, _ net.Destination) {
				defer received.Done()
				defer conn.Close()
				for {
					mb, err := conn.(buf.Reader).ReadMultiBuffer()
					buf.ReleaseMulti(mb)
					if err != nil {
						return
					}
				}
			}
			client := &stack{ctx: context.Background(), queues: near, mtu: testMTU, window: tcpWindow, conns: make(map[flow]*tcpConn), sockets: make(map[netip.AddrPort]*udpSocket), addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
			server.Start()
			client.Start()
			b.Cleanup(func() {
				server.Close()
				client.Close()
				for i := range near {
					near[i].(*queueLink).Close()
					far[i].(*queueLink).Close()
				}
			})
			chunk := make([]byte, 32<<10)
			each := max(int64(b.N)/int64(conns), 1)
			b.SetBytes(1)
			b.ResetTimer()
			var sent sync.WaitGroup
			for i := range conns {
				received.Add(1)
				sent.Add(1)
				go func() {
					defer sent.Done()
					conn, err := client.DialTCP(context.Background(), netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(80+i)))
					if err != nil {
						b.Error(err)
						received.Done()
						return
					}
					for left := each; left > 0; left -= int64(len(chunk)) {
						if _, err := conn.Write(chunk[:min(left, int64(len(chunk)))]); err != nil {
							b.Error(err)
							break
						}
					}
					conn.Close()
				}()
			}
			sent.Wait()
			received.Wait()
		})
	}
}
