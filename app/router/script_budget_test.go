package router

import (
	"context"
	"errors"
	"testing"
	"time"

	routing_session "github.com/xtls/xray-core/app/router/session"
	xlua "github.com/xtls/xray-core/common/lua"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// A connection that a routing script's own DNS query dispatches comes back
// to the router while the script still holds its state. That call must be
// counted as nested and refused at once when the nested budget is used up,
// not wait for the state its caller holds.
func TestRouterScriptReentryUsesNestedBudget(t *testing.T) {
	var r *Router
	var inner error
	d := &luaRouteDNSClient{}
	d.lookupCtx = func(ctx context.Context) ([]net.IP, uint32, error) {
		if !xlua.InCall(ctx) {
			t.Error("dns.Query from a routing script is not marked as inside a Lua call")
		}
		// As the dispatcher builds it for the query's UDP connection.
		reentry := &routing_session.Context{
			Ctx:      ctx,
			Inbound:  &session.Inbound{Tag: "dns"},
			Outbound: &session.Outbound{Target: net.UDPDestination(net.LocalHostIP, 53)},
			Content:  &session.Content{},
		}
		started := time.Now()
		_, inner = r.PickRoute(reentry)
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Errorf("the nested route call waited %v", elapsed)
		}
		return []net.IP{{127, 0, 0, 7}}, 60, nil
	}
	config := &Config{Script: writeRouteScript(t, `
local dns = require("xray.dns")
function HandleRoute(ctx, inbound)
    if inbound == "dns" then return "direct", "dns-route" end
    dns.Query("nested.example", true, false, false)
    return "direct", "outer-route"
end`)}
	r = new(Router)
	if err := r.Init(context.Background(), config, d, &luaRouteOutboundManager{}, nil); err != nil {
		t.Fatal(err)
	}
	r.script.poolOptions = []xlua.PoolOption{xlua.WithMaxActive(1), xlua.WithMaxNested(0)}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	route, err := r.PickRoute(newLuaRouteTestContext())
	if err != nil {
		t.Fatal(err)
	}
	if route.GetOutboundTag() != "direct" || route.GetRuleTag() != "outer-route" {
		t.Fatalf("route = %s/%s, want direct/outer-route", route.GetOutboundTag(), route.GetRuleTag())
	}
	if !errors.Is(inner, xlua.ErrNestedBudget) {
		t.Fatalf("nested route call error = %v, want ErrNestedBudget", inner)
	}
	if stats := r.script.pool.Stats(); stats.NestedRejected != 1 || stats.Active != 0 || stats.Nested != 0 {
		t.Fatalf("pool stats = %+v, want one nested rejection and nothing held", stats)
	}
}
