package core

import (
	"context"
	"maps"
	"reflect"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
)

// Builder creates instances that can use protocols, command services and
// transports besides the built-in ones. It starts from the package tables
// (ProxyInbounds, ProxyOutbounds, CommandServices and Transports) as they are
// when it is made, and leaves them alone.
//
// Each instance takes a copy of the builder's tables when it is built: what is
// added to the builder, or to the package tables, afterwards does not reach
// instances that exist.
//
// xray:api:beta
type Builder struct {
	inbounds   map[string]ProxyInboundCreator
	outbounds  map[string]ProxyOutboundCreator
	commands   map[string]CommandServiceCreator
	transports map[string]internet.Transport
}

// NewBuilder returns a builder holding the package tables as they are now.
func NewBuilder() *Builder {
	return &Builder{
		inbounds:   maps.Clone(ProxyInbounds),
		outbounds:  maps.Clone(ProxyOutbounds),
		commands:   maps.Clone(CommandServices),
		transports: maps.Clone(internet.Transports),
	}
}

func addCreator[F any](creators map[string]Creator[F], c Creator[F], kind string) error {
	if c.NewConfig == nil {
		return errors.New(kind, " creator has no configuration type")
	}
	if reflect.ValueOf(c.Build).IsNil() {
		return errors.New(kind, " creator has no constructor")
	}
	name := serial.GetMessageType(c.NewConfig())
	if _, ok := creators[name]; ok {
		return errors.New(kind, " already registered for ", name)
	}
	creators[name] = c
	return nil
}

// AddInbound registers an inbound proxy, under the name of its configuration
// type, see NewInboundCreator. It fails if one is registered for that type.
func (b *Builder) AddInbound(c ProxyInboundCreator) error {
	return addCreator(b.inbounds, c, "inbound proxy")
}

// AddOutbound registers an outbound proxy, under the name of its configuration
// type, see NewOutboundCreator. It fails if one is registered for that type.
func (b *Builder) AddOutbound(c ProxyOutboundCreator) error {
	return addCreator(b.outbounds, c, "outbound proxy")
}

// AddCommandService registers a gRPC command service, under the name of its
// configuration type, see NewCommandServiceCreator. It fails if one is
// registered for that type.
func (b *Builder) AddCommandService(c CommandServiceCreator) error {
	return addCreator(b.commands, c, "command service")
}

// AddTransport registers a transport under name, the protocol name stream
// settings use. It fails if one is registered under that name.
func (b *Builder) AddTransport(name string, t internet.Transport) error {
	if name == "" {
		return errors.New("transport has no name")
	}
	if t.NewConfig == nil {
		return errors.New("transport ", name, " has no configuration type")
	}
	if _, ok := b.transports[name]; ok {
		return errors.New("transport already registered for ", name)
	}
	b.transports[name] = t
	return nil
}

// New creates an Xray instance from config, with the builder's tables as
// they are now. Call Start to begin serving traffic.
//
// The variables in config.Env are set in the process first, so that
// components read them, and restored when the instance is closed, or at once
// if it cannot be created. The process environment is shared: instances
// that set the same variable should not overlap.
func (b *Builder) New(ctx context.Context, config *Config) (*Instance, error) {
	return newInstance(ctx, config, &registry{
		inbounds:   maps.Clone(b.inbounds),
		outbounds:  maps.Clone(b.outbounds),
		commands:   maps.Clone(b.commands),
		transports: internet.NewTransportTable(b.transports),
	})
}

// registry is the frozen set of creators and transports of one instance.
type registry struct {
	inbounds   map[string]ProxyInboundCreator
	outbounds  map[string]ProxyOutboundCreator
	commands   map[string]CommandServiceCreator
	transports *internet.TransportTable
}

type registryKey struct{}

// registryFromContext returns the registry of the instance ctx belongs to, or
// one that reads the package tables as they are.
func registryFromContext(ctx context.Context) *registry {
	if reg, ok := ctx.Value(registryKey{}).(*registry); ok {
		return reg
	}
	return &registry{
		inbounds:  ProxyInbounds,
		outbounds: ProxyOutbounds,
		commands:  CommandServices,
	}
}
