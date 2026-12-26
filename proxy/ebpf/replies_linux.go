package ebpf

import (
	"container/list"
	goerrors "errors"
	gonet "net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"golang.org/x/sys/unix"
)

const (
	// maxReplySockets bounds the sockets that answers are sent from, unless the process may have few files open.
	maxReplySockets = 4096
	// replySocketIdle is how long one stays that is not used.
	replySocketIdle = 30 * time.Second
)

// replySockets sends datagrams from any address and port, each of which takes a socket. They are shared by all sessions:
// a DNS server has one, not one for each query. Those unused for longest go when there are too many, as an app may hear
// from any number of others in one session that never ends, which BitTorrent does.
type replySockets struct {
	own   func(net.PacketConn)
	limit int
	idle  time.Duration

	mu      sync.Mutex
	sockets map[netip.AddrPort]*list.Element
	recent  list.List // of *replySocket, the last used first
	timer   *time.Timer
	closed  bool
}

type replySocket struct {
	from netip.AddrPort
	conn *gonet.UDPConn
	used time.Time
}

func newReplySockets(own func(net.PacketConn)) *replySockets {
	limit := maxReplySockets
	var files unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &files); err == nil {
		limit = int(max(min(uint64(files.Cur)/4, maxReplySockets), 16))
	}
	return &replySockets{own: own, limit: limit, idle: replySocketIdle}
}

// send returns net.ErrClosed once s is closed.
func (s *replySockets) send(from, to netip.AddrPort, payload []byte) error {
	if from.Addr().Is4() != to.Addr().Is4() {
		return errors.New("the client uses the other IP version")
	}
	for {
		conn, err := s.get(from)
		if err != nil {
			return err
		}
		_, err = conn.WriteToUDPAddrPort(payload, to)
		if goerrors.Is(err, gonet.ErrClosed) {
			continue // it had to make room for another just now, or get tells that all are closed
		}
		return err
	}
}

func (s *replySockets) get(from netip.AddrPort) (*gonet.UDPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, gonet.ErrClosed
	}
	now := time.Now()
	if e := s.sockets[from]; e != nil {
		socket := e.Value.(*replySocket)
		socket.used = now
		s.recent.MoveToFront(e)
		return socket.conn, nil
	}
	for len(s.sockets) >= s.limit {
		s.remove(s.recent.Back())
	}
	conn, err := dokodemo.FakeUDP(gonet.UDPAddrFromAddrPort(from), 0)
	if err != nil {
		return nil, err
	}
	s.own(conn)
	socket := &replySocket{from: from, conn: conn.(*gonet.UDPConn), used: now}
	if s.sockets == nil {
		s.sockets = make(map[netip.AddrPort]*list.Element)
	}
	s.sockets[from] = s.recent.PushFront(socket)
	if s.timer == nil {
		s.timer = time.AfterFunc(s.idle, s.removeIdle)
	}
	return socket.conn, nil
}

func (s *replySockets) remove(e *list.Element) {
	socket := s.recent.Remove(e).(*replySocket)
	delete(s.sockets, socket.from)
	_ = socket.conn.Close()
}

func (s *replySockets) removeIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.recent.Back(); e != nil; e = s.recent.Back() {
		if left := s.idle - time.Since(e.Value.(*replySocket).used); left > 0 {
			s.timer.Reset(max(left, s.idle/4)) // several at once
			return
		}
		s.remove(e)
	}
	s.timer = nil
}

func (s *replySockets) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	for e := s.recent.Back(); e != nil; e = s.recent.Back() {
		s.remove(e)
	}
	return nil
}
