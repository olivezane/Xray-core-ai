package ebpf

import (
	"context"
	goerrors "errors"
	gonet "net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// udpQueueSize bounds the bytes that wait for the outbound of one session, more are dropped.
const udpQueueSize = 256 * 1024

// udpUnanswered is how recent the last datagram of a session without an answer has to be when the session ends for the app
// to be told that there will be none. One that has not sent anything for longer does not wait for one.
const udpUnanswered = 5 * time.Second

// udpServer takes the captured datagrams of one IP version. All that come from one address and port are one session,
// wherever they go to, and the session takes answers from anywhere, which makes the inbound a full cone NAT.
type udpServer struct {
	handler *Handler
	conn    *net.UDPConn

	mu       sync.Mutex
	sessions map[net.Destination]*udpSession
}

type udpSession struct {
	reader *pipe.Reader
	writer *pipe.Writer
	last   atomic.Int64 // when the app sent something, in Unix nanoseconds
}

func (s *udpServer) serve() {
	oob := make([]byte, 128)
	for {
		payload := buf.New()
		n, oobn, flags, source, err := s.conn.ReadMsgUDPAddrPort(payload.Extend(buf.Size), oob)
		if err != nil {
			payload.Release()
			if goerrors.Is(err, gonet.ErrClosed) {
				return
			}
			errors.LogWarningInner(s.handler.ctx, err, "[ebpf] failed to read a datagram")
			time.Sleep(10 * time.Millisecond)
			continue
		}
		destination := internet.RetrieveOriginalDest(oob[:oobn])
		// what is sent to the socket itself has no destination
		if n == 0 || flags&unix.MSG_TRUNC != 0 || !destination.IsValid() || destination.Address.IP().IsLoopback() {
			payload.Release()
			continue
		}
		payload.Resize(0, int32(n))
		payload.UDP = &destination
		s.handle(net.UDPDestination(net.IPAddress(source.Addr().AsSlice()), net.Port(source.Port())), destination, payload)
	}
}

func (s *udpServer) handle(source, destination net.Destination, payload *buf.Buffer) {
	s.mu.Lock()
	current, found := s.sessions[source]
	if !found {
		reader, writer := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(udpQueueSize))
		current = &udpSession{reader: reader, writer: writer}
		s.sessions[source] = current
	}
	s.mu.Unlock()

	current.last.Store(time.Now().UnixNano())
	_ = current.writer.WriteMultiBuffer(buf.MultiBuffer{payload})
	if !found {
		go s.run(current, source, destination)
	}
}

func (s *udpServer) run(current *udpSession, source, destination net.Destination) {
	h := s.handler
	replies := &udpReplies{
		sockets: h.capture.replies,
		client:  addrPort(source),
		remote:  destination,
	}
	if h.downlinkCounter != nil {
		replies.count = func(n int) { h.downlinkCounter.Add(int64(n)) }
	}
	end := func() {
		s.mu.Lock()
		if s.sessions[source] == current {
			delete(s.sessions, source)
		}
		s.mu.Unlock()
		_ = current.writer.Close()
		current.reader.Interrupt()
		replies.Close()
	}
	defer end()
	stop := context.AfterFunc(h.ctx, end)
	defer stop()

	h.dispatch(
		&session.Inbound{Source: source, Local: destination, CanSpliceCopy: 3},
		destination,
		&buf.Link{
			Reader: &buf.TimeoutWrapperReader{Reader: current.reader, Counter: h.uplinkCounter},
			Writer: replies,
		},
	)
	if h.ctx.Err() != nil || replies.answered.Load() || time.Since(time.Unix(0, current.last.Load())) >= udpUnanswered {
		return
	}
	end() // the app may try again as soon as it knows
	h.capture.unreachable.report(addrPort(source), addrPort(destination))
}

// udpReplies sends datagrams to a client from the addresses they come from.
type udpReplies struct {
	sockets *replySockets
	client  netip.AddrPort
	remote  net.Destination // of datagrams that do not say where they come from
	count   func(int)

	answered, closed atomic.Bool
}

func (w *udpReplies) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		if w.closed.Load() {
			return gonet.ErrClosed
		}
		from := w.remote
		if b.UDP != nil && b.UDP.Address.Family().IsIP() {
			from = *b.UDP
		}
		w.answered.Store(true)
		err := w.sockets.send(addrPort(from), w.client, b.Bytes())
		if goerrors.Is(err, gonet.ErrClosed) {
			return err
		}
		if err != nil {
			// one datagram is lost, as it might be anywhere on its way
			errors.LogDebugInner(context.Background(), err, "[ebpf] failed to answer ", w.client, " from ", from)
			continue
		}
		if w.count != nil {
			w.count(int(b.Len()))
		}
	}
	return nil
}

func (w *udpReplies) Close() error {
	w.closed.Store(true)
	return nil
}

// addrPort returns the address and port of d, which has an IP.
func addrPort(d net.Destination) netip.AddrPort {
	addr, _ := netip.AddrFromSlice(d.Address.IP())
	return netip.AddrPortFrom(addr.Unmap(), uint16(d.Port))
}
