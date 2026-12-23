package ebpf

import (
	"context"
	goerrors "errors"
	gonet "net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// udpQueueSize bounds the bytes that wait for the outbound of one session, more are dropped.
const udpQueueSize = 256 * 1024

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

	_ = current.writer.WriteMultiBuffer(buf.MultiBuffer{payload})
	if !found {
		go s.run(current, source, destination)
	}
}

func (s *udpServer) run(current *udpSession, source, destination net.Destination) {
	h := s.handler
	replies := &udpReplies{
		own:    h.capture.ownConn,
		client: source.RawNetAddr().(*net.UDPAddr),
		remote: destination,
		conns:  make(map[net.Destination]net.PacketConn),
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
}

// udpReplies sends datagrams to a client from the addresses they come from, each of which takes a socket.
type udpReplies struct {
	own    func(net.PacketConn)
	client *net.UDPAddr
	remote net.Destination // of datagrams that do not say where they come from
	count  func(int)

	mu     sync.Mutex
	conns  map[net.Destination]net.PacketConn
	closed bool
}

func (w *udpReplies) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		from := w.remote
		if b.UDP != nil && b.UDP.Address.Family().IsIP() {
			from = *b.UDP
		}
		conn, err := w.conn(from)
		if goerrors.Is(err, gonet.ErrClosed) {
			return err
		}
		if err == nil {
			_, err = conn.WriteTo(b.Bytes(), w.client)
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

func (w *udpReplies) conn(from net.Destination) (net.PacketConn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, gonet.ErrClosed
	}
	if conn := w.conns[from]; conn != nil {
		return conn, nil
	}
	if from.Address.Family().IsIPv4() != w.remote.Address.Family().IsIPv4() {
		return nil, errors.New("the client uses the other IP version")
	}
	conn, err := dokodemo.FakeUDP(&net.UDPAddr{IP: from.Address.IP(), Port: int(from.Port)}, 0)
	if err != nil {
		return nil, err
	}
	w.own(conn)
	w.conns[from] = conn
	return conn, nil
}

func (w *udpReplies) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	for from, conn := range w.conns {
		_ = conn.Close()
		delete(w.conns, from)
	}
	return nil
}
