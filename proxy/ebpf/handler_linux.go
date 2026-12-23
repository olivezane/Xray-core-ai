package ebpf

import (
	"context"
	goerrors "errors"
	gonet "net"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is an eBPF inbound: it runs the capture, and dispatches what arrives at its sockets.
type Handler struct {
	ctx    context.Context
	cancel context.CancelFunc
	config *Config

	policyManager   proxy.PolicyManager
	dispatcher      routing.Dispatcher
	tag             string
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	capture *capture
}

var _ common.Runnable = (*Handler)(nil)

// New creates an eBPF inbound. Its tag, sniffing settings and traffic counters come from the inbound handler ctx
// carries, if any.
func New(ctx context.Context, config *Config, deps Deps) (*Handler, error) {
	if deps.Policy == nil {
		return nil, errors.New("eBPF inbound requires a policy manager")
	}
	if deps.Dispatcher == nil {
		return nil, errors.New("eBPF inbound requires a dispatcher")
	}
	if len(config.LocalInterfaces) == 0 && len(config.ForwardInterfaces) == 0 {
		return nil, errors.New("eBPF inbound requires an interface")
	}
	if !net.HasNetwork(config.Networks, net.Network_TCP) && !net.HasNetwork(config.Networks, net.Network_UDP) {
		return nil, errors.New("eBPF inbound requires TCP or UDP")
	}
	h := &Handler{config: config, policyManager: deps.Policy, dispatcher: deps.Dispatcher}
	if parent := proxyman.FromContext(ctx); parent != nil {
		h.tag = parent.Tag
		h.sniffingRequest = parent.SniffingRequest
		h.uplinkCounter = parent.UplinkCounter
		h.downlinkCounter = parent.DownlinkCounter
	}
	h.ctx, h.cancel = context.WithCancel(ctx)
	return h, nil
}

// Start implements common.Runnable.
func (h *Handler) Start() error {
	capture, err := startCapture(h.ctx, h.config)
	if err != nil {
		return errors.New("failed to start the eBPF inbound").Base(err)
	}
	h.capture = capture
	for _, listener := range capture.tcp {
		go h.serveTCP(listener)
	}
	for _, conn := range capture.udp {
		server := &udpServer{handler: h, conn: conn, sessions: make(map[net.Destination]*udpSession)}
		go server.serve()
	}
	return nil
}

// Close implements common.Closable.
func (h *Handler) Close() error {
	h.cancel()
	if h.capture == nil {
		return nil
	}
	return h.capture.Close()
}

// Network implements proxy.Inbound. The inbound has sockets of its own and asks for no others.
func (h *Handler) Network() []net.Network { return nil }

// Process implements proxy.Inbound. It is never called, see Network.
func (h *Handler) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

func (h *Handler) serveTCP(listener *net.TCPListener) {
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if goerrors.Is(err, gonet.ErrClosed) {
				return
			}
			errors.LogWarningInner(h.ctx, err, "[ebpf] failed to accept a connection")
			time.Sleep(100 * time.Millisecond) // most likely out of file descriptors
			continue
		}
		if conn.LocalAddr().String() == listener.Addr().String() {
			// someone connected to the socket itself, there is no destination
			_ = conn.Close()
			continue
		}
		go h.handleTCP(conn)
	}
}

func (h *Handler) handleTCP(raw *net.TCPConn) {
	defer raw.Close()
	stop := context.AfterFunc(h.ctx, func() { _ = raw.Close() })
	defer stop()

	var conn stat.Connection = raw
	if h.uplinkCounter != nil || h.downlinkCounter != nil {
		conn = &stat.CounterConnection{Connection: raw, ReadCounter: h.uplinkCounter, WriteCounter: h.downlinkCounter}
	}
	h.dispatch(
		&session.Inbound{
			Source:        net.DestinationFromAddr(raw.RemoteAddr()),
			Local:         net.DestinationFromAddr(raw.LocalAddr()),
			Conn:          conn,
			CanSpliceCopy: 1,
		},
		net.DestinationFromAddr(raw.LocalAddr()),
		&buf.Link{Reader: buf.NewReader(conn), Writer: buf.NewWriter(conn)},
	)
}

// dispatch routes a connection and returns when it is over.
func (h *Handler) dispatch(inbound *session.Inbound, destination net.Destination, link *buf.Link) {
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())

	inbound.Name = "ebpf"
	inbound.Tag = h.tag
	inbound.User = &protocol.MemoryUser{Level: h.config.UserLevel}
	ctx = session.ContextWithInbound(ctx, inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: h.sniffingRequest})
	ctx = session.SubContextFromMuxInbound(ctx)
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     destination,
		Status: log.AccessAccepted,
	})
	errors.LogInfo(ctx, "processing from ", inbound.Source, " to ", destination)

	if err := h.dispatcher.DispatchLink(ctx, destination, link); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
	}
}
