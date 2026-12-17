package inbound_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/proxy/vless/inbound"
)

type nopOutbounds struct{ inbound.OutboundManager }

func TestNewTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	full := inbound.Deps{Policy: new(policy.Instance), Stats: new(stats.Instance), Outbounds: nopOutbounds{}}
	for name, deps := range map[string]inbound.Deps{
		"policy":   {Stats: full.Stats, Outbounds: full.Outbounds},
		"stats":    {Policy: full.Policy, Outbounds: full.Outbounds},
		"outbound": {Policy: full.Policy, Stats: full.Stats},
	} {
		if _, err := inbound.New(ctx, &inbound.Config{}, deps); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("without the %s manager: %v", name, err)
		}
	}
	// No instance and no inbound handler in the context; the observatory is optional.
	if _, err := inbound.New(ctx, &inbound.Config{}, full); err != nil {
		t.Fatal(err)
	}
}
