package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func preMatchDomain(t *testing.T, rule string) []*geodata.DomainRule {
	t.Helper()
	rules, err := geodata.ParseDomainRules([]string{rule}, geodata.Domain_Substr)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func preMatchIP(t *testing.T, rule string) []*geodata.IPRule {
	t.Helper()
	rules, err := geodata.ParseIPRules([]string{rule})
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func preMatchContext(target net.Destination) *Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "tun", Source: net.TCPDestination(net.ParseAddress("10.0.0.2"), 1234)})
	ctx = session.ContextWithContent(ctx, new(session.Content))
	return ContextFromSession(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}}))
}

func TestPreMatch(t *testing.T) {
	to := func(tag string) *RoutingRule_Tag { return &RoutingRule_Tag{Tag: tag} }
	domain := &RoutingRule{Domain: preMatchDomain(t, "full:blocked.example"), TargetTag: to("domain")}
	ip := &RoutingRule{Ip: preMatchIP(t, "1.2.3.0/24"), TargetTag: to("ip")}
	inbound := &RoutingRule{InboundTag: []string{"tun"}, TargetTag: to("inbound")}
	otherInbound := &RoutingRule{InboundTag: []string{"socks"}, Domain: preMatchDomain(t, "full:blocked.example"), TargetTag: to("other")}
	source := &RoutingRule{SourceIp: preMatchIP(t, "10.0.0.0/8"), TargetTag: to("source")}
	protocol := &RoutingRule{Protocol: []string{"tls"}, TargetTag: to("protocol")}
	udpProtocol := &RoutingRule{Protocol: []string{"quic"}, Networks: []net.Network{net.Network_UDP}, TargetTag: to("quic")}
	port := &RoutingRule{PortList: &net.PortList{Range: []*net.PortRange{{From: 25, To: 25}}}, TargetTag: to("port")}
	balanced := &RoutingRule{InboundTag: []string{"tun"}, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "b"}}

	address := net.TCPDestination(net.ParseAddress("1.2.3.4"), 443)
	elsewhere := net.TCPDestination(net.ParseAddress("4.3.2.1"), 443)
	blocked := net.TCPDestination(net.DomainAddress("blocked.example"), 443)
	name := net.TCPDestination(net.DomainAddress("other.example"), 443)
	const everything = UnknownDomain | UnknownTargetIP | UnknownContent

	for _, test := range []struct {
		name     string
		strategy Config_DomainStrategy
		rules    []*RoutingRule
		target   net.Destination
		unknown  Unknown
		// tag is that of the route, empty for none
		tag       string
		uncertain bool
	}{
		{name: "no rules", target: address, unknown: everything},
		{name: "all known", rules: []*RoutingRule{domain, protocol, ip}, target: address, tag: "ip"},
		{name: "none matches", rules: []*RoutingRule{domain, protocol, ip}, target: elsewhere},
		{name: "rule of what is known", rules: []*RoutingRule{port, inbound}, target: address, unknown: everything, tag: "inbound"},
		{name: "source IP is always known", rules: []*RoutingRule{source}, target: address, unknown: everything, tag: "source"},
		{name: "domain to come", rules: []*RoutingRule{domain, inbound}, target: address, unknown: UnknownDomain, uncertain: true},
		{name: "domain to come but later", rules: []*RoutingRule{ip, domain}, target: address, unknown: UnknownDomain | UnknownContent, tag: "ip"},
		{name: "IP may change", rules: []*RoutingRule{ip}, target: address, unknown: UnknownTargetIP, uncertain: true},
		{name: "IP that is another may change", rules: []*RoutingRule{ip}, target: elsewhere, unknown: UnknownTargetIP, uncertain: true},
		{name: "protocol to come", rules: []*RoutingRule{protocol, inbound}, target: address, unknown: UnknownContent, uncertain: true},
		{name: "protocol does not matter for the other network", rules: []*RoutingRule{udpProtocol, inbound}, target: address, unknown: UnknownContent, tag: "inbound"},
		{name: "domain does not matter for another inbound", rules: []*RoutingRule{otherInbound, inbound}, target: address, unknown: everything, tag: "inbound"},
		{name: "uncertain to the end", rules: []*RoutingRule{port, domain}, target: address, unknown: UnknownDomain, uncertain: true},
		{name: "balancer", rules: []*RoutingRule{balanced}, target: address, uncertain: true},
		{name: "domain", rules: []*RoutingRule{domain, ip}, target: blocked, tag: "domain"},
		{name: "domain as is", rules: []*RoutingRule{ip}, target: name},
		{name: "domain resolved on demand", strategy: Config_IpOnDemand, rules: []*RoutingRule{ip}, target: name, uncertain: true},
		{name: "domain before one that is resolved on demand", strategy: Config_IpOnDemand, rules: []*RoutingRule{domain, ip}, target: blocked, tag: "domain"},
		{name: "address is not resolved on demand", strategy: Config_IpOnDemand, rules: []*RoutingRule{ip}, target: address, tag: "ip"},
		{name: "domain resolved if nothing matches", strategy: Config_IpIfNonMatch, rules: []*RoutingRule{ip}, target: name, uncertain: true},
		{name: "domain matches before it is resolved", strategy: Config_IpIfNonMatch, rules: []*RoutingRule{ip, inbound}, target: name, tag: "inbound"},
		{name: "nothing to resolve for", strategy: Config_IpIfNonMatch, rules: []*RoutingRule{port}, target: name},
		{name: "address if nothing matches", strategy: Config_IpIfNonMatch, rules: []*RoutingRule{ip}, target: elsewhere},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := new(Router)
			if err := r.Init(context.Background(), &Config{
				DomainStrategy: test.strategy,
				Rule:           test.rules,
				BalancingRule:  []*BalancingRule{{Tag: "b", OutboundSelector: []string{"x"}}},
			}, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			route, ok := r.PreMatch(preMatchContext(test.target), test.unknown)
			if ok == test.uncertain {
				t.Fatal("certain: ", ok)
			}
			tag := ""
			if route != nil {
				tag = route.OutboundTag
			}
			if tag != test.tag {
				t.Fatalf("route to %q, want %q", tag, test.tag)
			}
			// what is certain is what PickRoute finds, which nothing here needs DNS for if it is
			if ok {
				picked, err := r.PickRoute(preMatchContext(test.target))
				if (err == nil) != (route != nil) || err == nil && (picked.OutboundTag != tag || picked.RuleIndex != route.RuleIndex) {
					t.Fatal("PickRoute finds ", picked, ", error: ", err)
				}
			}
		})
	}
}

// A script can do anything, and is run only once for a connection.
func TestPreMatchScript(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route.lua")
	if err := os.WriteFile(path, []byte("function route(ctx) error('run') end"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := new(Router)
	if err := r.Init(context.Background(), &Config{Script: path}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if route, ok := r.PreMatch(preMatchContext(net.TCPDestination(net.LocalHostIP, 443)), 0); ok || route != nil {
		t.Fatal("certain with a script: ", route)
	}
}

func TestPreMatchWebhook(t *testing.T) {
	received := make(chan struct{}, 4)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received <- struct{}{} }))
	defer server.Close()
	r := new(Router)
	if err := r.Init(context.Background(), &Config{Rule: []*RoutingRule{{
		InboundTag: []string{"tun"},
		TargetTag:  &RoutingRule_Tag{Tag: "out"},
		Webhook:    &WebhookConfig{Url: server.URL},
	}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	route, ok := r.PreMatch(preMatchContext(net.TCPDestination(net.LocalHostIP, 443)), 0)
	if !ok || route == nil {
		t.Fatal("no route")
	}
	select {
	case <-received:
		t.Fatal("fired before the route is acted on")
	case <-time.After(100 * time.Millisecond):
	}
	route.Commit()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("not fired")
	}
}
