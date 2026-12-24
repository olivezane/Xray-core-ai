package core

import (
	"context"

	"github.com/xtls/xray-core/app/commander"
	logcommand "github.com/xtls/xray-core/app/log/command"
	observatorycommand "github.com/xtls/xray-core/app/observatory/command"
	"github.com/xtls/xray-core/app/outbound"
	proxymancommand "github.com/xtls/xray-core/app/proxyman/command"
	routercommand "github.com/xtls/xray-core/app/router/command"
	statscommand "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/ebpf"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/tailscale"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/tun"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	vmessinbound "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"google.golang.org/protobuf/proto"
)

// Creator pairs a configuration type with its constructor.
type Creator[F any] struct {
	NewConfig func() proto.Message
	Build     F
}

type (
	ProxyInboundCreator   = Creator[func(context.Context, proto.Message) (proxy.Inbound, error)]
	ProxyOutboundCreator  = Creator[func(context.Context, proto.Message) (proxy.Outbound, error)]
	CommandServiceCreator = Creator[func(context.Context, proto.Message) (commander.Service, error)]
)

// ProxyInbounds maps protobuf message names to inbound creators. Update it before creating instances:
// each instance copies the table when it is built. Prefer Builder.AddInbound, which leaves the table alone.
var ProxyInbounds = map[string]ProxyInboundCreator{
	serial.GetMessageType((*dokodemo.Config)(nil)):                        NewInboundCreator(withDeps(dokodemo.New, func(s *Instance) dokodemo.Deps { return dokodemo.Deps{Policy: policyOf(s)} })),
	serial.GetMessageType((*ebpf.Config)(nil)):                            NewInboundCreator(withDeps(ebpf.New, func(s *Instance) ebpf.Deps { return ebpf.Deps{Policy: policyOf(s), Dispatcher: s.Dispatcher} })),
	serial.GetMessageType((*http.ServerConfig)(nil)):                      NewInboundCreator(withDeps(http.NewServer, httpDeps)),
	serial.GetMessageType((*hysteria.ServerConfig)(nil)):                  NewInboundCreator(withDeps(hysteria.NewServer, hysteriaDeps)),
	serial.GetMessageType((*masque.ServerConfig)(nil)):                    NewInboundCreator(withDeps(masque.NewServer, masqueDeps)),
	serial.GetMessageType((*shadowsocks.ServerConfig)(nil)):               NewInboundCreator(withDeps(shadowsocks.NewServer, shadowsocksDeps)),
	serial.GetMessageType((*shadowsocks_2022.ServerConfig)(nil)):          NewInboundCreator(withDeps(shadowsocks_2022.NewServer, ss2022Deps)),
	serial.GetMessageType((*shadowsocks_2022.MultiUserServerConfig)(nil)): NewInboundCreator(withDeps(shadowsocks_2022.NewMultiServer, ss2022Deps)),
	serial.GetMessageType((*shadowsocks_2022.RelayServerConfig)(nil)):     NewInboundCreator(withDeps(shadowsocks_2022.NewRelayServer, ss2022Deps)),
	serial.GetMessageType((*socks.ServerConfig)(nil)):                     NewInboundCreator(withDeps(socks.NewServer, socksDeps)),
	serial.GetMessageType((*trojan.ServerConfig)(nil)):                    NewInboundCreator(withDeps(trojan.NewServer, trojanDeps)),
	serial.GetMessageType((*tun.Config)(nil)):                             NewInboundCreator(withDeps(tun.New, tunDeps)),
	serial.GetMessageType((*vlessinbound.Config)(nil)):                    NewInboundCreator(withDeps(vlessinbound.New, vlessInboundDeps)),
	serial.GetMessageType((*vmessinbound.Config)(nil)): NewInboundCreator(withDeps(vmessinbound.New, func(s *Instance) vmessinbound.Deps {
		return vmessinbound.Deps{Policy: policyOf(s)}
	})),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): NewInboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Server, error) {
		if cfg.IsClient {
			return nil, errors.New("WireGuard inbound requires a server configuration")
		}
		return wireguard.NewServer(ctx, cfg, wireguardDeps(ctx))
	}),
}

// ProxyOutbounds maps protobuf message names to outbound creators. Update it before creating instances:
// each instance copies the table when it is built. Prefer Builder.AddOutbound, which leaves the table alone.
var ProxyOutbounds = map[string]ProxyOutboundCreator{
	serial.GetMessageType((*dns.Config)(nil)): NewOutboundCreator(withDeps(dns.New, func(s *Instance) dns.Deps {
		return dns.Deps{DNS: s.DNS, Policy: policyOf(s), FakeDNS: s.FakeDNS}
	})),
	serial.GetMessageType((*freedom.Config)(nil)):                NewOutboundCreator(withDeps(freedom.New, func(s *Instance) freedom.Deps { return freedom.Deps{Policy: policyOf(s)} })),
	serial.GetMessageType((*http.ClientConfig)(nil)):             NewOutboundCreator(withDeps(http.NewClient, httpDeps)),
	serial.GetMessageType((*hysteria.ClientConfig)(nil)):         NewOutboundCreator(withDeps(hysteria.NewClient, hysteriaDeps)),
	serial.GetMessageType((*loopback.Config)(nil)):               NewOutboundCreator(withDeps(loopback.New, func(s *Instance) loopback.Deps { return loopback.Deps{Dispatcher: s.Dispatcher} })),
	serial.GetMessageType((*masque.ClientConfig)(nil)):           NewOutboundCreator(withDeps(masque.NewClient, masqueDeps)),
	serial.GetMessageType((*shadowsocks.ClientConfig)(nil)):      NewOutboundCreator(withDeps(shadowsocks.NewClient, shadowsocksDeps)),
	serial.GetMessageType((*shadowsocks_2022.ClientConfig)(nil)): NewOutboundCreator(withDeps(shadowsocks_2022.NewClient, ss2022Deps)),
	serial.GetMessageType((*socks.ClientConfig)(nil)):            NewOutboundCreator(withDeps(socks.NewClient, socksDeps)),
	serial.GetMessageType((*tailscale.Config)(nil)): NewOutboundCreator(withDeps(tailscale.New, func(s *Instance) tailscale.Deps {
		return tailscale.Deps{Policy: policyOf(s)}
	})),
	serial.GetMessageType((*trojan.ClientConfig)(nil)): NewOutboundCreator(withDeps(trojan.NewClient, trojanDeps)),
	serial.GetMessageType((*vlessoutbound.Config)(nil)): NewOutboundCreator(withDeps(vlessoutbound.New, func(s *Instance) vlessoutbound.Deps {
		return vlessoutbound.Deps{Policy: policyOf(s), Dispatcher: s.Dispatcher}
	})),
	serial.GetMessageType((*vmessoutbound.Config)(nil)): NewOutboundCreator(withDeps(vmessoutbound.New, func(s *Instance) vmessoutbound.Deps {
		return vmessoutbound.Deps{Policy: policyOf(s)}
	})),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): NewOutboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Handler, error) {
		if !cfg.IsClient {
			return nil, errors.New("WireGuard outbound requires a client configuration")
		}
		return wireguard.NewClient(ctx, cfg, wireguardDeps(ctx))
	}),
}

// CommandServices maps protobuf message names to gRPC service creators. Update it before creating instances:
// each instance copies the table when it is built. Prefer Builder.AddCommandService, which leaves the table alone.
var CommandServices = map[string]CommandServiceCreator{
	serial.GetMessageType((*commander.ReflectionConfig)(nil)): NewCommandServiceCreator(commander.NewReflectionService),
	serial.GetMessageType((*logcommand.Config)(nil)):          NewCommandServiceCreator(withDeps(logcommand.NewService, logCommandDeps)),
	serial.GetMessageType((*observatorycommand.Config)(nil)):  NewCommandServiceCreator(withDeps(observatorycommand.NewService, observatoryCommandDeps)),
	serial.GetMessageType((*proxymancommand.Config)(nil)):     NewCommandServiceCreator(withDeps(proxymancommand.NewService, proxymanCommandDeps)),
	serial.GetMessageType((*routercommand.Config)(nil)):       NewCommandServiceCreator(withDeps(routercommand.NewService, routerCommandDeps)),
	serial.GetMessageType((*statscommand.Config)(nil)):        NewCommandServiceCreator(withDeps(statscommand.NewService, statsCommandDeps)),
}

// NewInboundCreator returns the creator of an inbound proxy built by build
// from its configuration type P.
func NewInboundCreator[T proxy.Inbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyInboundCreator {
	return ProxyInboundCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (proxy.Inbound, error) {
			return build(ctx, config.(P))
		},
	}
}

// NewOutboundCreator returns the creator of an outbound proxy built by build
// from its configuration type P.
func NewOutboundCreator[T proxy.Outbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyOutboundCreator {
	return ProxyOutboundCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (proxy.Outbound, error) {
			return build(ctx, config.(P))
		},
	}
}

// NewCommandServiceCreator returns the creator of a gRPC command service built
// by build from its configuration type P.
func NewCommandServiceCreator[T commander.Service, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) CommandServiceCreator {
	return CommandServiceCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (commander.Service, error) {
			return build(ctx, config.(P))
		},
	}
}

// withDeps adapts a constructor that takes its dependencies explicitly to
// the creator form: deps picks them out of the instance the handler is built
// for, found from the context the handler is created with. Static handlers
// and handlers added at run time are built the same way.
func withDeps[T, P, D any](build func(context.Context, P, D) (T, error), deps func(*Instance) D) func(context.Context, P) (T, error) {
	return func(ctx context.Context, config P) (T, error) {
		s := xruntime.FromContext(ctx)
		if s == nil {
			var zero T
			return zero, errors.New("no Xray instance to build ", serial.GetMessageType(any(config).(proto.Message)), " for")
		}
		return build(ctx, config, deps(s))
	}
}

func httpDeps(s *Instance) http.Deps   { return http.Deps{Policy: policyOf(s)} }
func socksDeps(s *Instance) socks.Deps { return socks.Deps{Policy: policyOf(s)} }

func hysteriaDeps(s *Instance) hysteria.Deps { return hysteria.Deps{Policy: policyOf(s)} }
func shadowsocksDeps(s *Instance) shadowsocks.Deps {
	return shadowsocks.Deps{Policy: policyOf(s)}
}

func ss2022Deps(s *Instance) shadowsocks_2022.Deps {
	return shadowsocks_2022.Deps{Policy: policyOf(s)}
}
func trojanDeps(s *Instance) trojan.Deps { return trojan.Deps{Policy: policyOf(s)} }

func vlessInboundDeps(s *Instance) vlessinbound.Deps {
	deps := vlessinbound.Deps{Policy: s.Policy, Stats: s.Stats, Observatory: s.Observatory}
	if s.Outbound != nil {
		deps.Outbounds = s.Outbound
	}
	return deps
}

func tunDeps(s *Instance) tun.Deps {
	deps := tun.Deps{Policy: policyOf(s), Dispatcher: s.Dispatcher, DNS: s.DNS, FakeDNS: s.FakeDNS}
	if s.Router != nil {
		deps.Router = s.Router
	}
	if s.Outbound != nil {
		deps.Outbounds = s.Outbound
	}
	return deps
}

func masqueDeps(s *Instance) masque.Deps {
	return masque.Deps{Policy: policyOf(s), Dispatcher: s.Dispatcher}
}

// wireguardDeps returns the dependencies of a WireGuard handler built with
// ctx; the zero value without an instance, which the constructors reject.
func wireguardDeps(ctx context.Context) wireguard.Deps {
	s := xruntime.FromContext(ctx)
	if s == nil {
		return wireguard.Deps{}
	}
	return wireguard.Deps{Policy: policyOf(s), DNS: s.DNS, Dispatcher: s.Dispatcher}
}

func logCommandDeps(s *Instance) logcommand.Deps { return logcommand.Deps{Logger: s.Logger} }

func statsCommandDeps(s *Instance) statscommand.Deps { return statscommand.Deps{Stats: s.Stats} }

func routerCommandDeps(s *Instance) routercommand.Deps {
	return routercommand.Deps{Router: s.Router, Decisions: s.Decisions}
}

func observatoryCommandDeps(s *Instance) observatorycommand.Deps {
	return observatorycommand.Deps{Observatory: s.Observatory}
}

func proxymanCommandDeps(s *Instance) proxymancommand.Deps {
	return proxymancommand.Deps{
		Inbound:     s.Inbound,
		Outbound:    outboundOf(s),
		AddInbound:  s.AddInbound,
		AddOutbound: s.AddOutbound,
	}
}

// outboundOf returns the instance's outbound manager, or nil, not a typed
// nil, so that a component reports it missing.
func outboundOf(s *Instance) outbound.Manager {
	if s.Outbound == nil {
		return nil
	}
	return s.Outbound
}

// policyOf returns the instance's policy manager, or nil, not a typed nil,
// so that a proxy reports it missing.
func policyOf(s *Instance) proxy.PolicyManager {
	if s.Policy == nil {
		return nil
	}
	return s.Policy
}

func decodeConfig[F any](message *serial.TypedMessage, creators map[string]Creator[F], kind string) (F, proto.Message, error) {
	var zero F
	if message == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	creator, ok := creators[message.Type]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", message.Type)
	}
	config := creator.NewConfig()
	if err := proto.Unmarshal(message.Value, config); err != nil {
		return zero, nil, errors.New("failed to decode ", kind, " configuration: ", message.Type).Base(err)
	}
	return creator.Build, config, nil
}

// NewInboundProxy builds the proxy and returns its decoded configuration. It
// uses the creators of the instance ctx belongs to, or else ProxyInbounds.
func NewInboundProxy(ctx context.Context, message *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
	build, config, err := decodeConfig(message, registryFromContext(ctx).inbounds, "inbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, config)
	return p, config, err
}

// NewOutboundProxy builds the proxy and returns its decoded configuration. It
// uses the creators of the instance ctx belongs to, or else ProxyOutbounds.
func NewOutboundProxy(ctx context.Context, message *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
	build, config, err := decodeConfig(message, registryFromContext(ctx).outbounds, "outbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, config)
	return p, config, err
}
