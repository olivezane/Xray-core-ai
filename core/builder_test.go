package core_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"google.golang.org/protobuf/proto"
)

type nopOutbound struct{}

func (nopOutbound) Name() string { return "nop" }

func (nopOutbound) Process(context.Context, *buf.Link) error { return nil }

// customOutbound is an outbound whose configuration type, stats.Config, no
// built-in proxy uses.
func customOutbound() core.ProxyOutboundCreator {
	return core.NewOutboundCreator(func(context.Context, *stats.Config) (nopOutbound, error) {
		return nopOutbound{}, nil
	})
}

func configWithOutbound(settings proto.Message, stream *internet.StreamConfig) *core.Config {
	outbound := &core.OutboundHandlerConfig{ProxySettings: serial.ToTypedMessage(settings)}
	if stream != nil {
		outbound.SenderSettings = serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream})
	}
	return &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{outbound},
	}
}

func TestBuilderRegistersOutbound(t *testing.T) {
	config := configWithOutbound(&stats.Config{}, nil)
	if _, err := core.New(config); err == nil || !strings.Contains(err.Error(), "unsupported outbound proxy") {
		t.Fatalf("an unregistered outbound was built: %v", err)
	}

	b := core.NewBuilder()
	if err := b.AddOutbound(customOutbound()); err != nil {
		t.Fatal(err)
	}
	if err := b.AddOutbound(customOutbound()); err == nil {
		t.Fatal("the same outbound was registered twice")
	}
	if err := b.AddOutbound(core.ProxyOutboundCreator{}); err == nil {
		t.Fatal("an empty creator was registered")
	}
	instance, err := b.New(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}

	// The builder left the package table alone.
	if _, err := core.New(config); err == nil {
		t.Fatal("registering with a builder changed the package table")
	}
}

func TestBuilderRegistersTransport(t *testing.T) {
	config := configWithOutbound(&freedom.Config{}, &internet.StreamConfig{ProtocolName: "custom"})
	if _, err := core.New(config); err == nil || !strings.Contains(err.Error(), "unknown transport protocol") {
		t.Fatalf("an unregistered transport was used: %v", err)
	}

	b := core.NewBuilder()
	err := b.AddTransport("custom", internet.Transport{
		NewConfig: func() interface{} { return new(raw.Config) },
		NewDialer: internet.DialerFromFunc(raw.Dial),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddTransport("raw", internet.Transport{NewConfig: func() interface{} { return new(raw.Config) }}); err == nil {
		t.Fatal("a built-in transport was registered again")
	}
	instance, err := b.New(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceKeepsItsRegistry(t *testing.T) {
	b := core.NewBuilder()
	instance, err := b.New(context.Background(), configWithOutbound(&freedom.Config{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()

	// Changes made after the instance was built reach neither way.
	if err := b.AddOutbound(customOutbound()); err != nil {
		t.Fatal(err)
	}
	freedomType := serial.GetMessageType(&freedom.Config{})
	saved := core.ProxyOutbounds[freedomType]
	delete(core.ProxyOutbounds, freedomType)
	defer func() { core.ProxyOutbounds[freedomType] = saved }()

	added := &core.OutboundHandlerConfig{Tag: "added", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}
	if err := instance.AddOutbound(added); err != nil {
		t.Fatalf("removing a creator from the package table reached a built instance: %v", err)
	}
	custom := &core.OutboundHandlerConfig{Tag: "custom", ProxySettings: serial.ToTypedMessage(&stats.Config{})}
	if err := instance.AddOutbound(custom); err == nil {
		t.Fatal("an outbound added to the builder after the instance was built reached it")
	}
}

func TestCreatorOutsideInstanceFails(t *testing.T) {
	_, _, err := core.NewOutboundProxy(context.Background(), serial.ToTypedMessage(&freedom.Config{}))
	if err == nil || !strings.Contains(err.Error(), "no Xray instance") {
		t.Fatalf("building a proxy with no instance: %v", err)
	}
}
