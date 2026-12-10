package loopback

import (
	"context"

	proxyman "github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

type Loopback struct {
	inboundTag         string
	sniffingRequest    session.SniffingRequest
	dispatcherInstance routing.Dispatcher
}

func (l *Loopback) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "loopback"
	destination := ob.Target

	errors.LogInfo(ctx, "opening connection to ", destination)
	content := new(session.Content)
	content.SkipDNSResolve = session.SkipDNSResolveFromContext(ctx)
	content.SniffingRequest = l.sniffingRequest

	ctx = session.ContextWithContent(ctx, content)
	inbound := &session.Inbound{}
	if originInbound := session.InboundFromContext(ctx); originInbound != nil {
		// get a copy to avoid modifying the inbound tag in upstream context
		inbound = originInbound.Clone()
	}
	inbound.Tag = l.inboundTag
	ctx = session.ContextWithInbound(ctx, inbound)

	err := l.dispatcherInstance.DispatchLink(ctx, destination, link)
	if err != nil {
		return errors.New(ctx, "failed to process loopback connection").Base(err)
	}
	return nil
}

func (l *Loopback) init(config *Config, dispatcherInstance routing.Dispatcher) error {
	l.dispatcherInstance = dispatcherInstance
	l.inboundTag = config.InboundTag
	if config.Sniffing != nil && config.Sniffing.Enabled {
		request, err := proxyman.BuildSniffingRequest(config.Sniffing)
		if err != nil {
			return errors.New("failed to build loopback sniffing request").Base(err)
		}
		l.sniffingRequest = request
	}
	return nil
}

// ConfigObjects is what this package creates from a configuration, for
// main/distro/all to install: nothing registers itself here, so this is the whole
// surface this package adds to the configuration table.
var ConfigObjects = []common.ConfigObject{
	{
		Config: (*Config)(nil),
		New: func(ctx context.Context, config any) (any, error) {
			dispatcher, err := core.RequireFeature[routing.Dispatcher](core.MustFromContext(ctx))
			if err != nil {
				return nil, err
			}
			l := new(Loopback)
			if err := l.init(config.(*Config), dispatcher); err != nil {
				return nil, err
			}
			return l, nil
		},
	},
}
