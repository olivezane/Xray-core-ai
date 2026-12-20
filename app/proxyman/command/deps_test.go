package command_test

import (
	"context"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/testing/mocks"
)

func TestNewServiceTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	full := func() command.Deps {
		return command.Deps{
			Inbound:     new(inbound.Manager),
			Outbound:    mocks.NewOutboundManager(gomock.NewController(t)),
			AddInbound:  func(*configpb.InboundHandlerConfig) error { return nil },
			AddOutbound: func(*configpb.OutboundHandlerConfig) error { return nil },
		}
	}
	service, err := command.NewService(ctx, &command.Config{}, full())
	if err != nil {
		t.Fatal(err)
	}
	if service == nil {
		t.Fatal("no service")
	}

	for name, drop := range map[string]func(*command.Deps){
		"inbound manager":  func(d *command.Deps) { d.Inbound = nil },
		"outbound manager": func(d *command.Deps) { d.Outbound = nil },
		"AddInbound":       func(d *command.Deps) { d.AddInbound = nil },
		"AddOutbound":      func(d *command.Deps) { d.AddOutbound = nil },
	} {
		deps := full()
		drop(&deps)
		if _, err := command.NewService(ctx, &command.Config{}, deps); err == nil {
			t.Errorf("a handler service was built without its %s", name)
		}
	}
}
