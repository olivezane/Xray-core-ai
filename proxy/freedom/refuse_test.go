package freedom

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

func TestRefuse(t *testing.T) {
	ips := func(rule string) []*geodata.IPRule {
		rules, err := geodata.ParseIPRules([]string{rule})
		if err != nil {
			t.Fatal(err)
		}
		return rules
	}
	port := func(p uint32) *net.PortList { return &net.PortList{Range: []*net.PortRange{{From: p, To: p}}} }
	block := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}}
	allow := &FirewallConfig{Action: RuleAction_Allow}
	blockIP := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}, Ip: ips("1.2.3.0/24")}
	allowIP := &FirewallConfig{Action: RuleAction_Allow, Ip: ips("1.2.3.0/24")}
	blockUDP := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}, Networks: []net.Network{net.Network_UDP}}
	blockPort := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}, PortList: port(443)}
	slow := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{Min: 5, Max: 7}}
	standard := &FirewallConfig{Action: RuleAction_Block}
	reply := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}, Reply: &Reply{Type: "custom", CustomResponseData: []byte("no")}}
	replyHTTP := &FirewallConfig{Action: RuleAction_Block, Delay: &Range{}, Reply: &Reply{Type: "http"}}

	tcp := func(address string, port net.Port) net.Destination {
		return net.TCPDestination(net.ParseAddress(address), port)
	}
	unknown := net.Destination{Network: net.Network_TCP, Port: 443}
	redirect := func(address string, port uint32) *DestinationOverride {
		server := &protocol.ServerEndpoint{Port: port}
		if address != "" {
			server.Address = net.NewIPOrDomain(net.ParseAddress(address))
		}
		return &DestinationOverride{Server: server}
	}

	for _, test := range []struct {
		name     string
		rules    []*FirewallConfig
		override *DestinationOverride
		inbound  string
		target   net.Destination
		refused  bool
		min, max time.Duration
		// mayNot is set if nothing is refused at all
		mayNot bool
	}{
		{name: "no rules", target: tcp("1.2.3.4", 443), mayNot: true},
		{name: "allow only", rules: []*FirewallConfig{allow}, target: tcp("1.2.3.4", 443), mayNot: true},
		{name: "block", rules: []*FirewallConfig{block}, target: tcp("1.2.3.4", 443), refused: true},
		{name: "block an unknown address", rules: []*FirewallConfig{block}, target: unknown, refused: true},
		{name: "block a domain", rules: []*FirewallConfig{block}, target: tcp("blocked.invalid", 443), refused: true},
		{name: "allowed first", rules: []*FirewallConfig{allow, block}, target: tcp("1.2.3.4", 443)},
		{name: "block an IP", rules: []*FirewallConfig{blockIP}, target: tcp("1.2.3.4", 443), refused: true},
		{name: "another IP", rules: []*FirewallConfig{blockIP}, target: tcp("4.3.2.1", 443)},
		{name: "block an IP, unknown address", rules: []*FirewallConfig{blockIP, block}, target: unknown},
		{name: "allow an IP, domain", rules: []*FirewallConfig{allowIP, block}, target: tcp("some.invalid", 443)},
		{name: "allow another IP", rules: []*FirewallConfig{allowIP, block}, target: tcp("4.3.2.1", 443), refused: true},
		{name: "other network", rules: []*FirewallConfig{blockUDP}, target: tcp("1.2.3.4", 443)},
		{name: "network", rules: []*FirewallConfig{blockUDP}, target: net.UDPDestination(net.LocalHostIP, 443), refused: true},
		{name: "port", rules: []*FirewallConfig{blockPort}, target: unknown, refused: true},
		{name: "other port", rules: []*FirewallConfig{blockPort}, target: tcp("1.2.3.4", 80)},
		{name: "delay", rules: []*FirewallConfig{slow}, target: tcp("1.2.3.4", 443), refused: true, min: 5 * time.Second, max: 7 * time.Second},
		{name: "default delay", rules: []*FirewallConfig{standard}, target: tcp("1.2.3.4", 443), refused: true, min: 30 * time.Second, max: 90 * time.Second},
		{name: "reply", rules: []*FirewallConfig{reply}, target: tcp("1.2.3.4", 443)},
		{name: "http reply", rules: []*FirewallConfig{replyHTTP}, target: tcp("1.2.3.4", 443)},
		{name: "http reply that UDP does not get", rules: []*FirewallConfig{replyHTTP}, target: net.UDPDestination(net.LocalHostIP, 443), refused: true},
		{name: "redirect to a blocked IP", rules: []*FirewallConfig{blockIP}, override: redirect("1.2.3.4", 0), target: unknown, refused: true},
		{name: "redirect from a blocked IP", rules: []*FirewallConfig{blockIP}, override: redirect("4.3.2.1", 0), target: tcp("1.2.3.4", 443)},
		{name: "redirect to a blocked port", rules: []*FirewallConfig{blockPort}, override: redirect("", 443), target: tcp("1.2.3.4", 80), refused: true},
		{name: "private address of a tunnel", inbound: "wireguard", target: tcp("192.168.0.1", 443), refused: true, min: 30 * time.Second, max: 90 * time.Second},
		{name: "public address of a tunnel", inbound: "wireguard", target: tcp("1.2.3.4", 443)},
		{name: "domain of a tunnel", inbound: "wireguard", target: tcp("some.invalid", 443)},
		{name: "allowed private address of a tunnel", rules: []*FirewallConfig{allow}, inbound: "wireguard", target: tcp("192.168.0.1", 443)},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := new(Handler)
			config := &Config{Firewall: test.rules, DestinationOverride: test.override}
			if err := h.Init(config, nil); err != nil {
				t.Fatal(err)
			}
			if may := h.MayRefuse(test.inbound); may == test.mayNot {
				t.Fatal("may refuse: ", may)
			}
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Name: test.inbound})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: tcp("original.invalid", 443)}})
			delay, refused := h.Refuse(ctx, test.target)
			if refused != test.refused || delay < test.min || delay > test.max {
				t.Fatal("refused: ", refused, " after ", delay)
			}

			// what is behind another outbound is not for this one to block
			h = &Handler{usesDialerProxy: true}
			if err := h.Init(config, nil); err != nil {
				t.Fatal(err)
			}
			if _, refused := h.Refuse(ctx, test.target); refused || h.MayRefuse(test.inbound) {
				t.Fatal("refused by a freedom that is not the final outbound")
			}
		})
	}
}
