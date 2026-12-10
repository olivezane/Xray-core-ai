package commander

import (
	"context"
	stderrors "errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/commander/rest"
	"github.com/xtls/xray-core/app/metrics"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal/done"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
)

// Commander is a Xray feature that provides gRPC methods to external clients.
type Commander struct {
	sync.Mutex
	server     *grpc.Server
	httpServer *http.Server
	services   []Service
	ohm        outbound.Manager
	ctx        context.Context
	tag        string
	listen     string
	restOpts   rest.Options
	restAPI    *rest.API
}

// NewCommander creates a new Commander based on the given config.
func NewCommander(ctx context.Context, config *Config) (*Commander, error) {
	c := &Commander{
		tag:    config.Tag,
		listen: config.Listen,
		ctx:    ctx,
		restOpts: rest.Options{
			Secret:       config.Secret,
			AllowOrigins: config.AllowOrigins,
			UI:           config.UI,
			Reader:       config.Reader,
		},
	}

	for _, rawConfig := range config.Service {
		// A service is configured by a plain Go value now; one that is still a
		// message is read the way protobuf reads it.
		serviceConfig := common.UnwrapSettings(rawConfig)
		if serviceConfig == any(rawConfig) {
			message, err := rawConfig.GetInstance()
			if err != nil {
				return nil, err
			}
			serviceConfig = message
		}
		rawService, err := common.CreateObject(ctx, serviceConfig)
		if err != nil {
			return nil, err
		}
		service, ok := rawService.(Service)
		if !ok {
			return nil, errors.New("not a Service.")
		}
		c.services = append(c.services, service)
	}

	return c, nil
}

// Type implements common.HasType.
func (c *Commander) Type() any {
	return (*Commander)(nil)
}

// Wire implements core.Wirer: with a tag, the commander serves through an
// outbound it adds to the outbound manager of the instance. A service that uses
// other features is wired here too, so one whose feature is missing fails the
// start of the instance instead of every call it serves.
func (c *Commander) Wire(v *core.Instance) (err error) {
	if c.ohm, err = core.RequireFeature[outbound.Manager](v); err != nil {
		return err
	}
	for _, service := range c.services {
		if w, ok := service.(core.Wirer); ok {
			if err := w.Wire(v); err != nil {
				return err
			}
		}
	}
	return nil
}

// Start implements common.Runnable.
func (c *Commander) Start() error {
	c.Lock()
	grpcServer := grpc.NewServer()
	for _, service := range c.services {
		service.Register(grpcServer)
	}
	c.server = grpcServer
	c.Unlock()

	debugHandler, err := metrics.NewDebugHandler(c.ctx)
	if err != nil {
		return err
	}

	opts := c.restOpts
	opts.Extra = debugHandler
	restAPI, err := rest.New(c.ctx, opts)
	if err != nil {
		return err
	}

	// A single port serves the gRPC API, the HTTP API and /debug/vars + /debug/pprof.
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcServer.ServeHTTP(w, r)
			return
		}
		restAPI.ServeHTTP(w, r)
	})
	httpServer := &http.Server{
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second, // G112: never let a client hold a header read open
		Protocols:         new(http.Protocols),
	}
	httpServer.Protocols.SetHTTP1(true)
	httpServer.Protocols.SetUnencryptedHTTP2(true)

	c.Lock()
	c.httpServer = httpServer
	c.restAPI = restAPI
	c.Unlock()

	listen := func(listener net.Listener) {
		if err := httpServer.Serve(listener); err != nil && !stderrors.Is(err, http.ErrServerClosed) && !stderrors.Is(err, net.ErrClosed) {
			errors.LogErrorInner(context.Background(), err, "failed to start api server")
		}
	}

	if len(c.listen) > 0 {
		var addr net.Addr

		if strings.HasPrefix(c.listen, "/") || strings.HasPrefix(c.listen, "@") {
			addr = &net.UnixAddr{Name: c.listen, Net: "unix"}
		} else {
			tcpAddr, err := net.ResolveTCPAddr("tcp", c.listen)
			if err != nil {
				errors.LogErrorInner(context.Background(), err, "API server failed to parse listen address ", c.listen)
				return err
			}
			addr = tcpAddr
		}
		l, err := internet.ListenSystem(context.Background(), addr, nil)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "API server failed to listen on ", c.listen)
			return err
		}
		errors.LogInfo(context.Background(), "API server listening on ", l.Addr())
		if tcp, ok := l.Addr().(*net.TCPAddr); ok && !strings.EqualFold(c.restOpts.UI, "off") {
			host := tcp.String()
			if tcp.IP.IsUnspecified() {
				host = net.JoinHostPort("127.0.0.1", strconv.Itoa(tcp.Port))
			}
			errors.LogInfo(context.Background(), "dashboard: http://", host, "/ui/")
		}
		if c.restOpts.Secret == "" && !isLocal(l.Addr()) {
			errors.LogWarning(context.Background(), "the API on ", l.Addr(), " is reachable from other hosts and has no secret: set api.secret")
		}
		go listen(l)
		return nil
	}

	listener := &OutboundListener{
		buffer: make(chan net.Conn, 4),
		done:   done.New(),
	}

	go listen(listener)

	if err := c.ohm.RemoveHandler(context.Background(), c.tag); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to remove existing handler")
	}

	return c.ohm.AddHandler(context.Background(), &Outbound{
		tag:      c.tag,
		listener: listener,
	})
}

// Close implements common.Closable.
func (c *Commander) Close() error {
	c.Lock()
	defer c.Unlock()

	if c.httpServer != nil {
		if err := c.httpServer.Close(); err != nil && !stderrors.Is(err, http.ErrServerClosed) {
			errors.LogInfoInner(context.Background(), err, "failed to close api server")
		}
		c.httpServer = nil
	}

	if c.server != nil {
		c.server.Stop()
		c.server = nil
	}

	if c.restAPI != nil {
		_ = c.restAPI.Close()
		c.restAPI = nil
	}

	return nil
}

// isLocal says whether addr only takes connections from this host.
func isLocal(addr net.Addr) bool {
	switch a := addr.(type) {
	case *net.UnixAddr:
		return true
	case *net.TCPAddr:
		return a.IP.IsLoopback()
	}
	return false
}

// ConfigObjects is what this package creates from a configuration, for
// main/distro/all to install: nothing registers itself here, so this is the whole
// surface this package adds to the configuration table.
var ConfigObjectsCommander = []common.ConfigObject{
	{
		Config: (*Config)(nil),
		New: func(ctx context.Context, cfg any) (any, error) {
			return NewCommander(ctx, cfg.(*Config))
		},
	},
}
