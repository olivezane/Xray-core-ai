// Package tailscale is an outbound that carries connections over a tailnet.
//
// The outbound runs a Tailscale node inside the process with tsnet: the node has
// its own user-space network stack and its own state, so it neither creates a TUN
// device nor changes the routes of the system, and it works next to a Tailscale
// client installed on the same machine.
package tailscale

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/logtail"
	"tailscale.com/tsnet"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// defaultHostname is the name of a node whose configuration gives none.
const defaultHostname = "xray"

// readyTimeout bounds how long a connection waits for the node to join the
// tailnet before it gives up.
const readyTimeout = 30 * time.Second

// ConfigObjects is what this package creates from a configuration, for
// main/distro/all to install: nothing registers itself here, so this is the whole
// surface this package adds to the configuration table.
var ConfigObjects = []common.ConfigObject{
	{
		Config: (*Config)(nil),
		New: func(ctx context.Context, config any) (any, error) {
			return New(ctx, config.(*Config))
		},
	},
}

// Handler is a tailscale outbound.
type Handler struct {
	policy   policy.Manager
	server   *tsnet.Server
	config   *Config
	uplink   stats.Counter
	downlink stats.Counter

	startOnce sync.Once
	// ready is closed once the node is up and its preferences are applied, or
	// once that failed; upErr then says which.
	ready  chan struct{}
	upErr  error
	ctx    context.Context
	cancel context.CancelFunc
}

// New creates a tailscale outbound from its settings. The node does not start
// until Start is called, or until the first connection.
func New(ctx context.Context, config *Config) (*Handler, error) {
	v := core.MustFromContext(ctx)
	p := core.MustFeature[policy.Manager](v)
	h, err := newHandler(p, config)
	if err != nil {
		return nil, err
	}
	if handler := session.FullHandlerFromContext(ctx); handler != nil {
		if tag := handler.Tag(); tag != "" {
			h.uplink, h.downlink = statCounters(v, p, tag)
		}
	}
	return h, nil
}

func newHandler(p policy.Manager, config *Config) (*Handler, error) {
	hostname := config.Hostname
	if hostname == "" {
		hostname = defaultHostname
	}
	dir := config.StateDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, errors.New("tailscale: no stateDir is set and there is no user configuration directory to keep the state in").Base(err)
		}
		dir = filepath.Join(base, "xray", "tailscale", hostname)
	}
	if config.Port > 65535 {
		return nil, errors.New("tailscale: invalid port ", config.Port)
	}

	// The node would upload its logs to log.tailscale.com; an Xray process keeps
	// its logs to itself. This holds for the whole process, which is what every
	// tailscale outbound wants anyway.
	logtail.Disable()

	h := &Handler{
		policy: p,
		config: config,
		ready:  make(chan struct{}),
	}
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.server = &tsnet.Server{
		Dir:           dir,
		Hostname:      hostname,
		AuthKey:       config.AuthKey,
		ControlURL:    config.ControlURL,
		Ephemeral:     config.Ephemeral,
		AdvertiseTags: config.AdvertiseTags,
		Port:          uint16(config.Port),
		UserLogf:      userLogf,
		Logf:          debugLogf,
	}
	return h, nil
}

func statCounters(v *core.Instance, p policy.Manager, tag string) (uplink, downlink stats.Counter) {
	if !p.ForSystem().Stats.OutboundUplink && !p.ForSystem().Stats.OutboundDownlink {
		return nil, nil
	}
	m := core.MustFeature[stats.Manager](v)
	if p.ForSystem().Stats.OutboundUplink {
		uplink, _ = m.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>uplink")
	}
	if p.ForSystem().Stats.OutboundDownlink {
		downlink, _ = m.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>downlink")
	}
	return uplink, downlink
}

// userLogf is where the node says what its user should see, such as the URL to
// log it in with; a line with a URL in it is one the user has to act on.
func userLogf(format string, args ...any) {
	msg := "tailscale: " + fmt.Sprintf(format, args...)
	if strings.Contains(msg, "://") {
		errors.LogWarning(context.Background(), msg)
		return
	}
	errors.LogInfo(context.Background(), msg)
}

// debugLogf is the verbose log of the backend of the node.
func debugLogf(format string, args ...any) {
	errors.LogDebug(context.Background(), "tailscale: ", fmt.Sprintf(format, args...))
}

// Start implements common.Runnable: it brings the node up in the background, so
// that it joins the tailnet (or asks to be logged in) when Xray starts rather
// than at the first connection.
func (h *Handler) Start() error {
	h.startOnce.Do(func() { go h.up() })
	return nil
}

func (h *Handler) up() {
	defer close(h.ready)
	status, err := h.server.Up(h.ctx)
	if err != nil {
		h.upErr = err
		if h.ctx.Err() == nil {
			errors.LogError(context.Background(), "tailscale: failed to join the tailnet: ", err)
		}
		return
	}
	if err := h.applyPrefs(); err != nil {
		h.upErr = err
		errors.LogError(context.Background(), "tailscale: ", err)
		return
	}
	ips := make([]string, 0, len(status.TailscaleIPs))
	for _, ip := range status.TailscaleIPs {
		ips = append(ips, ip.String())
	}
	errors.LogWarning(context.Background(), "tailscale: ", h.server.Hostname, " joined the tailnet as ", strings.Join(ips, ", "))
}

// applyPrefs sets the preferences the configuration says. Every one of them is
// set, even to its zero value: the node keeps its preferences in its state, and a
// setting removed from the configuration must not linger from an earlier run.
func (h *Handler) applyPrefs() error {
	lc, err := h.server.LocalClient()
	if err != nil {
		return err
	}
	prefs := ipn.Prefs{
		RouteAll:               h.config.AcceptRoutes,
		ExitNodeAllowLANAccess: h.config.ExitNodeAllowLANAccess,
	}
	if h.config.ExitNode != "" {
		st, err := lc.Status(h.ctx)
		if err != nil {
			return err
		}
		if err := prefs.SetExitNodeIP(h.config.ExitNode, st); err != nil {
			return errors.New("invalid exit node ", h.config.ExitNode).Base(err)
		}
	}
	_, err = lc.EditPrefs(h.ctx, &ipn.MaskedPrefs{
		Prefs:                     prefs,
		RouteAllSet:               true,
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	})
	if err != nil {
		return errors.New("failed to apply the preferences").Base(err)
	}
	return nil
}

// waitReady waits until the node is up, for at most readyTimeout.
func (h *Handler) waitReady(ctx context.Context) error {
	h.startOnce.Do(func() { go h.up() })
	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()
	select {
	case <-h.ready:
		if h.upErr != nil {
			return errors.New("tailscale is not running").Base(h.upErr)
		}
		return nil
	case <-timer.C:
		return errors.New("tailscale has not joined the tailnet yet; if it has to be logged in, the log has the URL")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// QueryDNS asks the resolver of the node for name, as 100.100.100.100 answers
// on a device running Tailscale: MagicDNS names, the split DNS routes of the
// tailnet and its global nameservers. qtype is a record type such as "A" or
// "AAAA"; the answer is the raw DNS response. It implements the TailnetResolver
// the "tailscale://<tag>" name server of the DNS feature asks.
func (h *Handler) QueryDNS(ctx context.Context, name string, qtype string) ([]byte, error) {
	if err := h.waitReady(ctx); err != nil {
		return nil, err
	}
	lc, err := h.server.LocalClient()
	if err != nil {
		return nil, err
	}
	payload, _, err := lc.QueryDNS(ctx, name, qtype)
	if err != nil {
		return nil, errors.New("tailscale: failed to resolve ", name).Base(err)
	}
	return payload, nil
}

// dial opens a connection over the tailnet. A MagicDNS name is resolved by the
// node itself.
func (h *Handler) dial(ctx context.Context, timeout time.Duration, dest net.Destination) (net.Conn, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	conn, err := h.server.Dial(ctx, dest.Network.SystemString(), dest.NetAddr())
	if err != nil {
		return nil, err
	}
	if h.uplink != nil || h.downlink != nil {
		return &stat.CounterConnection{Connection: conn, ReadCounter: h.downlink, WriteCounter: h.uplink}, nil
	}
	return conn, nil
}

// Process implements proxy.Outbound.Process.
func (h *Handler) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "tailscale"
	ob.CanSpliceCopy = 3
	destination := ob.Target

	if err := h.waitReady(ctx); err != nil {
		return err
	}

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	sessionPolicy := h.policy.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)

	if newCtx != nil {
		ctx = newCtx
	}

	var reader buf.Reader
	var writer buf.Writer
	switch destination.Network {
	case net.Network_TCP:
		errors.LogInfo(ctx, "tailscale: opening connection to ", destination)
		conn, err := h.dial(ctx, sessionPolicy.Timeouts.Handshake, destination)
		if err != nil {
			return errors.New("failed to open a TCP connection to ", destination, " over the tailnet").Base(err)
		}
		defer conn.Close()
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case net.Network_UDP:
		errors.LogInfo(ctx, "tailscale: opening UDP session to ", destination)
		s := newUDPSession(ctx, destination, func(ctx context.Context, dest net.Destination) (net.Conn, error) {
			return h.dial(ctx, sessionPolicy.Timeouts.Handshake, dest)
		})
		defer s.Close()
		// The first packet decides whether the session can start at all.
		if _, err := s.conn(destination); err != nil {
			return errors.New("failed to open a UDP connection to ", destination, " over the tailnet").Base(err)
		}
		reader = s
		writer = s
	default:
		return errors.New("unsupported network ", destination.Network)
	}

	requestFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return errors.New("connection ends").Base(err)
	}
	return nil
}

// Close implements common.Closable: it takes the node off the tailnet.
func (h *Handler) Close() error {
	h.cancel()
	neverStarted := false
	h.startOnce.Do(func() {
		neverStarted = true
		h.upErr = errors.New("the outbound is closed")
		close(h.ready)
	})
	if neverStarted {
		return nil
	}
	// Close of tsnet must not run before or alongside its Start, which up()
	// calls: wait for up() to return, which the cancel above hastens.
	<-h.ready
	return h.server.Close()
}
