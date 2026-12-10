package router

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
)

// TestBalancerNeedsObservatory pins that a balancer whose strategy picks from
// observatory reports fails the start of the instance when there is no
// observatory, instead of starting and falling back on every pick.
func TestBalancerNeedsObservatory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rule     *BalancingRule
		observed bool
		wantErr  bool
	}{
		{name: "leastPing without observatory", rule: &BalancingRule{Strategy: "leastPing"}, wantErr: true},
		{name: "leastLoad without observatory", rule: &BalancingRule{Strategy: "leastLoad", StrategySettings: &StrategyLeastLoadConfig{}}, wantErr: true},
		{name: "random with fallback without observatory", rule: &BalancingRule{Strategy: "random", FallbackTag: "direct"}, wantErr: true},
		{name: "roundRobin with fallback without observatory", rule: &BalancingRule{Strategy: "roundRobin", FallbackTag: "direct"}, wantErr: true},
		{name: "random without fallback", rule: &BalancingRule{Strategy: "random"}},
		{name: "leastPing with observatory", rule: &BalancingRule{Strategy: "leastPing"}, observed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.rule.Tag = "balance"
			tc.rule.OutboundSelector = []string{"direct"}
			apps := []any{
				&dispatcher.Config{},
				&proxyman.OutboundConfig{},
				&proxyman.InboundConfig{},
				&Config{BalancingRule: []*BalancingRule{tc.rule}},
			}
			if tc.observed {
				apps = append(apps, &observatory.Config{})
			}
			_, err := core.New(&core.Config{App: apps})
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "needs an observatory") {
					t.Fatalf("error = %v, want one saying the balancer needs an observatory", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
