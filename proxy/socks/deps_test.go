package socks_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/socks"
)

type defaultPolicy struct{}

func (defaultPolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }

func TestNewTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	deps := socks.Deps{Policy: defaultPolicy{}}
	if _, err := socks.NewServer(ctx, &socks.ServerConfig{}, socks.Deps{}); err == nil {
		t.Fatal("an inbound was built without a policy manager")
	}
	if _, err := socks.NewServer(ctx, &socks.ServerConfig{}, deps); err != nil {
		t.Fatal(err)
	}

	client := &socks.ClientConfig{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 1080}}
	if _, err := socks.NewClient(ctx, client, socks.Deps{}); err == nil {
		t.Fatal("an outbound was built without a policy manager")
	}
	if _, err := socks.NewClient(ctx, client, deps); err != nil {
		t.Fatal(err)
	}
}
