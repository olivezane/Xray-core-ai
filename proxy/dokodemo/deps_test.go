package dokodemo_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/dokodemo"
)

type defaultPolicy struct{}

func (defaultPolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }

func TestNewTakesExplicitDeps(t *testing.T) {
	config := &dokodemo.Config{AllowedNetworks: []net.Network{net.Network_TCP}}
	if _, err := dokodemo.New(context.Background(), config, dokodemo.Deps{}); err == nil {
		t.Fatal("a dokodemo-door inbound was built without a policy manager")
	}
	// No instance and no inbound handler in the context.
	if _, err := dokodemo.New(context.Background(), config, dokodemo.Deps{Policy: defaultPolicy{}}); err != nil {
		t.Fatal(err)
	}
}
