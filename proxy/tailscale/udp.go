package tailscale

import (
	"context"
	"io"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// errSessionClosed is what a write to a closed UDP session returns.
var errSessionClosed = errors.New("UDP session closed")

// udpDialFunc opens a UDP connection to one destination over the tailnet.
type udpDialFunc func(ctx context.Context, dest net.Destination) (net.Conn, error)

// udpSession carries the packets of one UDP link. A packet may name its own
// destination, so the session keeps one connected socket on the tailnet for each
// destination it has sent to, and the replies of each come back marked with that
// destination, as the client addressed it.
type udpSession struct {
	ctx    context.Context
	target net.Destination
	dial   udpDialFunc

	mu     sync.Mutex
	conns  map[string]net.Conn
	closed bool

	in        chan *buf.Buffer
	done      chan struct{}
	closeOnce sync.Once
}

func newUDPSession(ctx context.Context, target net.Destination, dial udpDialFunc) *udpSession {
	return &udpSession{
		ctx:    ctx,
		target: target,
		dial:   dial,
		conns:  make(map[string]net.Conn),
		in:     make(chan *buf.Buffer, 64),
		done:   make(chan struct{}),
	}
}

// conn returns the socket for dest, opening it on first use.
func (s *udpSession) conn(dest net.Destination) (net.Conn, error) {
	key := dest.NetAddr()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errSessionClosed
	}
	if c, ok := s.conns[key]; ok {
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()

	// Dial without the lock: resolving a name may take a while, and the other
	// destinations of the session should not wait for it.
	c, err := s.dial(s.ctx, dest)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		c.Close()
		return nil, errSessionClosed
	}
	if old, ok := s.conns[key]; ok {
		s.mu.Unlock()
		c.Close()
		return old, nil
	}
	s.conns[key] = c
	s.mu.Unlock()

	go s.read(c, key, dest)
	return c, nil
}

// read passes the replies arriving on c to the reader of the session.
func (s *udpSession) read(c net.Conn, key string, dest net.Destination) {
	defer s.drop(key, c)
	for {
		b := buf.New()
		b.Resize(0, buf.Size)
		n, err := c.Read(b.Bytes())
		if err != nil {
			b.Release()
			return
		}
		b.Resize(0, int32(n))
		from := dest
		b.UDP = &from
		select {
		case s.in <- b:
		case <-s.done:
			b.Release()
			return
		}
	}
}

// drop forgets the socket of key if it is still c, and closes c.
func (s *udpSession) drop(key string, c net.Conn) {
	s.mu.Lock()
	if s.conns[key] == c {
		delete(s.conns, key)
	}
	s.mu.Unlock()
	c.Close()
}

// WriteMultiBuffer implements buf.Writer. A packet that cannot be sent is dropped,
// as UDP would: one unreachable destination does not end the session.
func (s *udpSession) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		dest := s.target
		if b.UDP != nil {
			dest = *b.UDP
			dest.Network = net.Network_UDP
		}
		c, err := s.conn(dest)
		if err != nil {
			if err == errSessionClosed {
				buf.ReleaseMulti(mb[i:])
				return err
			}
			errors.LogInfoInner(s.ctx, err, "tailscale: dropping a UDP packet to ", dest)
			b.Release()
			continue
		}
		if _, err := c.Write(b.Bytes()); err != nil {
			errors.LogInfoInner(s.ctx, err, "tailscale: failed to send a UDP packet to ", dest)
			s.drop(dest.NetAddr(), c)
		}
		b.Release()
	}
	return nil
}

// ReadMultiBuffer implements buf.Reader.
func (s *udpSession) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case b := <-s.in:
		return buf.MultiBuffer{b}, nil
	case <-s.done:
		return nil, io.EOF
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// Close closes every socket of the session.
func (s *udpSession) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		for key, c := range s.conns {
			c.Close()
			delete(s.conns, key)
		}
		s.mu.Unlock()
		close(s.done)
		for {
			select {
			case b := <-s.in:
				b.Release()
			default:
				return
			}
		}
	})
	return nil
}
