package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type staticOutboundManager struct {
	outbound.Manager
	tags []string
}

func (m *staticOutboundManager) Select([]string) []string {
	return append([]string(nil), m.tags...)
}

func tcpRoutingContext() routing.Context {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	return routing_session.AsRoutingContext(ctx)
}

func roundRobinConfig() *Config {
	return &Config{
		Rule: []*RoutingRule{{
			TargetTag: &RoutingRule_BalancingTag{BalancingTag: "balance"},
			Networks:  []net.Network{net.Network_TCP},
		}},
		BalancingRule: []*BalancingRule{{
			Tag:              "balance",
			OutboundSelector: []string{"out-"},
			Strategy:         "roundRobin",
		}},
	}
}

func TestEvaluateRouteKeepsRoundRobinTurn(t *testing.T) {
	r := new(Router)
	if err := r.Init(context.Background(), roundRobinConfig(), nil, &staticOutboundManager{tags: []string{"out-a", "out-b", "out-c"}}, nil); err != nil {
		t.Fatal(err)
	}
	pick := func(evaluate bool) string {
		t.Helper()
		var route routing.Route
		var err error
		if evaluate {
			route, err = r.EvaluateRoute(tcpRoutingContext())
		} else {
			route, err = r.PickRoute(tcpRoutingContext())
		}
		if err != nil {
			t.Fatal(err)
		}
		return route.GetOutboundTag()
	}

	if got := pick(false); got != "out-a" {
		t.Fatalf("first pick %s, want out-a", got)
	}
	for range 5 {
		if got := pick(true); got != "out-b" {
			t.Fatalf("evaluation reported %s, want the next pick out-b", got)
		}
	}
	if got := pick(false); got != "out-b" {
		t.Fatalf("pick after evaluations %s, want out-b", got)
	}
	if got := pick(false); got != "out-c" {
		t.Fatalf("pick %s, want out-c", got)
	}
}

func TestEvaluateRouteFiresNoWebhook(t *testing.T) {
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		received.Add(1)
	}))
	defer server.Close()

	r := new(Router)
	config := &Config{Rule: []*RoutingRule{{
		TargetTag: &RoutingRule_Tag{Tag: "direct"},
		Networks:  []net.Network{net.Network_TCP},
		Webhook:   &WebhookConfig{Url: server.URL},
	}}}
	if err := r.Init(context.Background(), config, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for range 3 {
		route, err := r.EvaluateRoute(tcpRoutingContext())
		if err != nil || route.GetOutboundTag() != "direct" {
			t.Fatalf("EvaluateRoute = %v, %v", route, err)
		}
	}
	if _, err := r.PickRoute(tcpRoutingContext()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for received.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// Give an evaluation's event the time to arrive after the pick's.
	time.Sleep(100 * time.Millisecond)
	if n := received.Load(); n != 1 {
		t.Fatalf("webhook received %d events, want only the one of PickRoute", n)
	}
}

func TestReloadRulesFailureKeepsRouting(t *testing.T) {
	r := new(Router)
	if err := r.Init(context.Background(), roundRobinConfig(), nil, &staticOutboundManager{tags: []string{"out-a"}}, nil); err != nil {
		t.Fatal(err)
	}
	before := r.routing.Load()

	bad := &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{Tag: "direct"},
				Webhook:   &WebhookConfig{Url: "http://127.0.0.1:1/"},
			},
			{TargetTag: &RoutingRule_BalancingTag{BalancingTag: "missing"}},
		},
		BalancingRule: []*BalancingRule{{Tag: "other", OutboundSelector: []string{"out-"}}},
	}
	if err := r.ReloadRules(bad, false); err == nil {
		t.Fatal("reloading rules with a missing balancer succeeded")
	}
	after := r.routing.Load()
	if after != before {
		t.Fatal("a failed reload replaced the routing in effect")
	}
	if _, ok := r.balancer("other"); ok {
		t.Fatal("a failed reload published its balancers")
	}
	route, err := r.PickRoute(tcpRoutingContext())
	if err != nil || route.GetOutboundTag() != "out-a" {
		t.Fatalf("route after a failed reload = %v, %v", route, err)
	}
}

func TestEvaluateRouteScriptKeepsRoundRobinTurn(t *testing.T) {
	config := roundRobinConfig()
	config.Rule = nil
	config.Script = writeRouteScript(t, `
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, nil, err
end`)
	r := new(Router)
	if err := r.Init(context.Background(), config, nil, &staticOutboundManager{tags: []string{"out-a", "out-b"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for _, step := range []struct {
		evaluate bool
		want     string
	}{{false, "out-a"}, {true, "out-b"}, {true, "out-b"}, {false, "out-b"}, {false, "out-a"}} {
		var route routing.Route
		var err error
		if step.evaluate {
			route, err = r.EvaluateRoute(tcpRoutingContext())
		} else {
			route, err = r.PickRoute(tcpRoutingContext())
		}
		if err != nil || route.GetOutboundTag() != step.want {
			t.Fatalf("evaluate=%v: route %v, %v, want %s", step.evaluate, route, err, step.want)
		}
	}
}

func TestScriptRouteBeforeStartFails(t *testing.T) {
	config := &Config{Script: writeRouteScript(t, `function HandleRoute() return "x" end`)}
	r := new(Router)
	if err := r.Init(context.Background(), config, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EvaluateRoute(tcpRoutingContext()); err == nil {
		t.Fatal("a routing script ran before Start")
	}
}
