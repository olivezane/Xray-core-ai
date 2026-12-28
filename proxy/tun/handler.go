package tun

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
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
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// FlowAdmission decides whether an incoming TUN flow may be dispatched.
// Returning false closes the connection before routing.
type FlowAdmission func(source, destination net.Destination) bool

// Handler is managing object that tie together tun interface, ip stack and dispatch connections to the routing
type Handler struct {
	// Each TUN dispatch inherits the handler lifetime under the instance root.
	ctx    context.Context
	cancel context.CancelFunc
	config *Config
	stack  Stack
	tun    Tun

	policyManager   proxy.PolicyManager
	dispatcher      routing.Dispatcher
	tag             string
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter
	updater         *InterfaceUpdater // this inbound's own, set on the TUN device
	// dialerController binds outbound sockets to the updater's interface while this inbound is up.
	dialerController *internet.DialerControllerRegistration
	flowAdmission    atomic.Pointer[FlowAdmission]
	deps             Deps
	echo             *echoForwarder // nil if the stack answers all echo requests
}

// SetFlowAdmission sets the admission callback for incoming flows on this TUN handler.
// Pass nil to clear it.
func (t *Handler) SetFlowAdmission(f FlowAdmission) {
	if f == nil {
		t.flowAdmission.Store(nil)
		return
	}
	t.flowAdmission.Store(&f)
}

type tunUDPStatsWriter struct {
	writer  buf.Writer
	counter stats.Counter
}

func (w *tunUDPStatsWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for len(mb) > 0 {
		remaining, packet := buf.SplitFirst(mb)
		packetSize := packet.Len()
		if err := w.writer.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			buf.ReleaseMulti(remaining)
			return err
		}
		w.counter.Add(int64(packetSize))
		mb = remaining
	}
	return nil
}

// TCPWriter is the writing side of a TCP connection of the stack for the dispatcher. It has no Close: the outbound
// closes its writer when the other side has no more to send, and the system may still be sending
type TCPWriter struct {
	Writer buf.Writer
	// Counter counts what is written, if there is one
	Counter stats.Counter
}

func (w *TCPWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	size := mb.Len()
	if err := w.Writer.WriteMultiBuffer(mb); err != nil {
		return err
	}
	if w.Counter != nil {
		w.Counter.Add(int64(size))
	}
	return nil
}

// ConnectionHandler interface with the only method that stack is going to push new connections to
type ConnectionHandler interface {
	HandleConnection(conn net.Conn, destination net.Destination)
}

// PreMatcher is a ConnectionHandler that is asked about a connection before it is opened
type PreMatcher interface {
	// PreMatch reports whether a connection goes nowhere, and how long the one who opens it is to wait for being told.
	// payload is the first packet of UDP, which it may not keep. A connection that it refuses is not handed on to
	// HandleConnection: TCP gets a reset for an answer to its SYN, UDP the word that the port is closed
	PreMatch(source, destination net.Destination, payload []byte) (delay time.Duration, refused bool)
}

// Handler implements PreMatcher
var _ PreMatcher = (*Handler)(nil)

// Handler implements ConnectionHandler
var _ ConnectionHandler = (*Handler)(nil)

// Handler implements EchoHandler
var _ EchoHandler = (*Handler)(nil)

// Handler implements common.Runnable
var _ common.Runnable = (*Handler)(nil)

func (t *Handler) Start() error {
	tunName := t.config.Name
	tunInterface, err := NewTun(t.config)
	if err != nil {
		return err
	}

	// Until the TUN is up, a failure releases this inbound's updater with the device.
	started := false
	defer func() {
		if !started {
			_ = t.dialerController.Close()
			t.dialerController = nil
			if t.updater != nil {
				t.updater.Close()
			}
		}
	}()

	if t.config.AutoOutboundsInterface != "" {
		u, err := newOutboundInterfaceUpdater(tunInterface, t.config.AutoOutboundsInterface)
		if err != nil {
			_ = tunInterface.Close()
			return err
		}
		t.updater = u
		registration, err := registerOutboundDialerController(u)
		if err != nil {
			// An embedder's custom system dialer does not run controllers; it has
			// to keep its own sockets off the TUN, as it had to before.
			errors.LogWarningInner(t.ctx, err, "outbound sockets are not bound to the outbound interface")
		}
		t.dialerController = registration
	}

	errors.LogInfo(t.ctx, tunName, " created")

	tunStackOptions := StackOptions{
		Tun:         tunInterface,
		MTU:         t.config.MTU,
		IdleTimeout: t.policyManager.ForLevel(t.config.UserLevel).Timeouts.ConnectionIdle,
	}
	tunStack, err := NewStack(t.ctx, tunStackOptions, t)
	if err != nil {
		_ = tunInterface.Close()
		return err
	}

	err = tunStack.Start()
	if err != nil {
		_ = tunStack.Close()
		_ = tunInterface.Close()
		return err
	}

	err = tunInterface.Start()
	if err != nil {
		_ = tunStack.Close()
		_ = tunInterface.Close()
		return err
	}

	// Platform-specific system DNS takeover, where the platform implements it.
	// Rather no TUN than one that the system DNS bypasses.
	if c, ok := tunInterface.(interface {
		ConfigureSystemDNS(context.Context, string) error
	}); ok {
		if err := c.ConfigureSystemDNS(t.ctx, t.tag); err != nil {
			_ = tunStack.Close()
			_ = tunInterface.Close()
			return errors.New("unable to set the system DNS (remove autoSystemDnsToGateway to run without)").Base(err)
		}
	}

	t.stack = tunStack
	t.tun = tunInterface
	started = true

	errors.LogInfo(t.ctx, tunName, " up")
	return nil
}

// outboundInterfaceFixedName maps the "auto" selector to the empty fixed name
// that makes InterfaceUpdater discover the outbound interface automatically.
// The configured value itself is left untouched.
func outboundInterfaceFixedName(configured string) string {
	if configured == "auto" {
		return ""
	}
	return configured
}

// newOutboundInterfaceUpdater creates the updater owned by one TUN device and
// hands it to the device, so that its route monitor watches the same updater
// rather than one a second TUN inbound would overwrite.
func newOutboundInterfaceUpdater(tunInterface Tun, configured string) (*InterfaceUpdater, error) {
	tunIndex, err := tunInterface.Index()
	if err != nil {
		return nil, err
	}
	u := &InterfaceUpdater{tunIndex: tunIndex, fixedName: outboundInterfaceFixedName(configured)}
	if su, ok := tunInterface.(interface{ setUpdater(*InterfaceUpdater) }); ok {
		su.setUpdater(u)
	}
	u.Update()
	return u, nil
}

// registerOutboundDialerController installs the controller that binds outbound
// sockets to u's interface. The caller unregisters it when the inbound goes
// down; a dial that started before that may still run it, and it does nothing
// once u is closed.
func registerOutboundDialerController(u *InterfaceUpdater) (*internet.DialerControllerRegistration, error) {
	return internet.AddDialerController(func(network, address string, c syscall.RawConn) error {
		if u.IsClosed() {
			return nil
		}
		iface := u.Get()
		if iface == nil {
			errors.LogInfo(context.Background(), "[tun] falied to set interface > iface == nil")
			return errors.New("iface not found")
		}
		var controlErr, sockErr error
		controlErr = c.Control(func(fd uintptr) {
			addrPort, _ := netip.ParseAddrPort(address)
			// skip loopback
			if addrPort.Addr().IsLoopback() || strings.HasPrefix(strings.ToLower(address), "localhost:") {
				return
			}
			err := setinterface(network, address, fd, iface)
			if err != nil {
				sockErr = errors.New("[tun] falied to set interface").Base(err)
			}
		})
		if sockErr != nil {
			return sockErr
		}
		return controlErr
	})
}

// HandleConnection pass the connection coming from the ip stack to the routing dispatcher
func (t *Handler) HandleConnection(conn net.Conn, destination net.Destination) {
	// when handling is done with any outcome, always signal back to the incoming connection
	// to close, send completion packets back to the network, and cleanup
	defer conn.Close()

	source := net.DestinationFromAddr(conn.RemoteAddr())
	if admit := t.flowAdmission.Load(); admit != nil && !(*admit)(source, destination) {
		return
	}

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	ctx = t.sessionContext(ctx, source, destination)
	errors.LogInfo(ctx, "processing from ", source, " to ", destination)

	// both kinds of connection are buf.Reader and buf.Writer, what they carry is counted on the way
	reader := &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn), Counter: t.uplinkCounter}
	writer := buf.NewWriter(conn)
	if destination.Network != net.Network_UDP {
		writer = &TCPWriter{Writer: writer, Counter: t.downlinkCounter}
	} else if t.downlinkCounter != nil {
		writer = &tunUDPStatsWriter{writer: writer, counter: t.downlinkCounter}
	}

	link := &buf.Link{
		Reader: reader,
		Writer: writer,
	}
	if err := t.dispatcher.DispatchLink(ctx, destination, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
}

// PreMatch implements PreMatcher with what routing says about the connection
func (t *Handler) PreMatch(source, destination net.Destination, payload []byte) (time.Duration, bool) {
	matcher, ok := t.dispatcher.(routing.PreMatcher)
	if !ok || t.flowAdmission.Load() != nil {
		// the admission goes before routing, and is only asked once about a connection
		return 0, false
	}
	return matcher.PreMatch(t.sessionContext(t.ctx, source, destination), destination, payload)
}

// sessionContext returns ctx with what the dispatcher is told about a connection
func (t *Handler) sessionContext(ctx context.Context, source, destination net.Destination) context.Context {
	ctx = c.ContextWithID(ctx, session.NewID())

	inbound := session.Inbound{
		Name:          "tun",
		Tag:           t.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User: &protocol.MemoryUser{
			Level: t.config.UserLevel,
		},
	}

	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: t.sniffingRequest,
	})
	ctx = session.SubContextFromMuxInbound(ctx)

	return log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     destination,
		Status: log.AccessAccepted,
		Reason: "",
	})
}

// Close implements common.Closable.
func (t *Handler) Close() error {
	// cancel first so every dispatch in flight unwinds, then close the stack (resets TCP, ends UDP flows)
	// and the tun
	if t.cancel != nil {
		t.cancel()
	}
	_ = t.dialerController.Close()
	if t.updater != nil {
		t.updater.Close()
	}
	return errors.Combine(common.CloseIfExists(t.stack), common.CloseIfExists(t.tun))
}

// Network implements proxy.Inbound
// and exists only to comply to proxy interface, declaring it doesn't listen on any network,
// making the process not open any port for this inbound (input will be network interface)
func (t *Handler) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound
// and exists only to comply to proxy interface, which should never get any inputs due to no listening ports
func (t *Handler) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	return nil
}

// New creates a TUN inbound. Its tag, sniffing settings and traffic counters
// come from the inbound handler ctx carries, if any.
func New(ctx context.Context, config *Config, deps Deps) (*Handler, error) {
	if deps.Policy == nil {
		return nil, errors.New("TUN inbound requires a policy manager")
	}
	if deps.Dispatcher == nil {
		return nil, errors.New("TUN inbound requires a dispatcher")
	}
	t := &Handler{config: config}
	if parent := proxyman.FromContext(ctx); parent != nil {
		t.tag = parent.Tag
		t.sniffingRequest = parent.SniffingRequest
		t.uplinkCounter = parent.UplinkCounter
		t.downlinkCounter = parent.DownlinkCounter
	}
	t.ctx, t.cancel = context.WithCancel(contextWithSystemDNSDeps(ctx, deps, config.UserLevel))
	t.policyManager = deps.Policy
	t.dispatcher = deps.Dispatcher
	t.deps = deps
	if config.ForwardEcho {
		t.echo = &echoForwarder{ctx: t.ctx, decide: t.echoWay, idle: echoIdle}
	}

	return t, nil
}
