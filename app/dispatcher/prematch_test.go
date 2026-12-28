package dispatcher

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// quicInitial is the first packet of a QUIC connection to www.google.com.
const quicInitial = "cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b"

// refusingHandler refuses everything that it is asked about, and takes note of
// it.
type refusingHandler struct {
	recordingHandler
	targets []net.Destination
}

func (h *refusingHandler) MayRefuse(inboundName string) bool { return inboundName != "never" }

func (h *refusingHandler) Refuse(_ context.Context, target net.Destination) (time.Duration, bool) {
	h.targets = append(h.targets, target)
	return time.Minute, true
}

type preMatchManager struct {
	outbound.Manager
	block  *refusingHandler
	direct *recordingHandler
	// blockDefault makes block the default outbound
	blockDefault bool
}

func (m *preMatchManager) ListHandlers(context.Context) []outbound.Handler {
	return []outbound.Handler{m.direct, m.block}
}

func (m *preMatchManager) GetHandler(tag string) outbound.Handler {
	switch tag {
	case "block":
		return m.block
	case "direct":
		return m.direct
	}
	return nil
}

func (m *preMatchManager) GetDefaultHandler() outbound.Handler {
	if m.blockDefault {
		return m.block
	}
	return m.direct
}

func TestPreMatch(t *testing.T) {
	domain := func(rule string) *router.RoutingRule {
		rules, err := geodata.ParseDomainRules([]string{rule}, geodata.Domain_Substr)
		if err != nil {
			t.Fatal(err)
		}
		return &router.RoutingRule{Domain: rules, TargetTag: &router.RoutingRule_Tag{Tag: "block"}}
	}
	ips, err := geodata.ParseIPRules([]string{"1.2.3.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	to := func(tag string) *router.RoutingRule_Tag { return &router.RoutingRule_Tag{Tag: tag} }
	ip := &router.RoutingRule{Ip: ips, TargetTag: to("block")}
	inbound := &router.RoutingRule{InboundTag: []string{"tun"}, TargetTag: to("block")}
	quic := &router.RoutingRule{Protocol: []string{"quic"}, TargetTag: to("block")}
	direct := &router.RoutingRule{InboundTag: []string{"tun"}, TargetTag: to("direct")}
	missing := &router.RoutingRule{InboundTag: []string{"tun"}, TargetTag: to("missing")}
	google := domain("full:www.google.com")

	tcp := net.TCPDestination(net.ParseAddress("1.2.3.4"), 443)
	udp := net.UDPDestination(net.ParseAddress("1.2.3.4"), 443)
	initial, err := hex.DecodeString(quicInitial)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := bytes.Clone(initial)
	sniffAll := sniffing([]string{"tls", "http", "quic"}, false, false)
	routeOnly := sniffing([]string{"tls", "http", "quic"}, false, true)
	noOverride := sniffing(nil, false, false)

	for _, test := range []struct {
		name         string
		rules        []*router.RoutingRule
		blockDefault bool
		ctx          func(context.Context) context.Context
		inboundName  string
		dest         net.Destination
		payload      []byte
		refused      bool
		via          decisions.Via
		route        string
		// target is what the outbound is asked about if it is not dest
		target *net.Destination
	}{
		{name: "rule", rules: []*router.RoutingRule{ip}, dest: tcp, refused: true, via: decisions.ByRule, route: "rule #0"},
		{name: "default", blockDefault: true, dest: tcp, refused: true, via: decisions.ByDefault, route: "default"},
		{name: "other default", dest: tcp},
		{name: "other outbound", rules: []*router.RoutingRule{direct}, blockDefault: true, dest: tcp},
		{name: "missing outbound", rules: []*router.RoutingRule{missing}, blockDefault: true, dest: tcp},
		{name: "inbound that nothing refuses", rules: []*router.RoutingRule{ip}, inboundName: "never", dest: tcp},
		{
			name: "forced outbound", rules: []*router.RoutingRule{ip}, dest: tcp,
			ctx: func(ctx context.Context) context.Context { return session.SetForcedOutboundTagToContext(ctx, "block") },
		},
		{name: "TCP may be sniffed to go elsewhere", rules: []*router.RoutingRule{ip}, ctx: sniffAll, dest: tcp},
		{name: "TCP sniffed for its domain only", rules: []*router.RoutingRule{ip}, ctx: routeOnly, dest: tcp, refused: true, via: decisions.ByRule, route: "rule #0"},
		{name: "TCP sniffed for its protocol only", rules: []*router.RoutingRule{google, ip}, ctx: noOverride, dest: tcp, refused: true, via: decisions.ByRule, route: "rule #1"},
		{name: "TCP with a domain to come", rules: []*router.RoutingRule{google, ip}, ctx: routeOnly, dest: tcp},
		{
			name: "TCP whatever it is sniffed to be", rules: []*router.RoutingRule{inbound}, ctx: sniffAll, dest: tcp, refused: true, via: decisions.ByRule, route: "rule #0",
			target: &net.Destination{Network: net.Network_TCP, Port: 443},
		},
		{name: "UDP by its protocol", rules: []*router.RoutingRule{quic}, ctx: noOverride, dest: udp, payload: initial, refused: true, via: decisions.ByRule, route: "rule #0"},
		{
			name: "UDP by its domain", rules: []*router.RoutingRule{google}, ctx: sniffAll, dest: udp, payload: initial, refused: true, via: decisions.ByRule, route: "rule #0",
			target: &net.Destination{Network: net.Network_UDP, Address: net.DomainAddress("www.google.com"), Port: 443},
		},
		{name: "UDP by its domain for routing", rules: []*router.RoutingRule{google}, ctx: routeOnly, dest: udp, payload: initial, refused: true, via: decisions.ByRule, route: "rule #0"},
		{name: "UDP that is not sniffed", rules: []*router.RoutingRule{quic}, dest: udp, payload: initial},
		{name: "UDP of no known protocol", rules: []*router.RoutingRule{quic, ip}, ctx: sniffAll, dest: udp, payload: []byte("hello, this is nothing that is known"), refused: true, via: decisions.ByRule, route: "rule #1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newDispatcherFixture(t)
			ohm := &preMatchManager{block: &refusingHandler{recordingHandler: recordingHandler{tag: "block"}}, direct: &recordingHandler{tag: "direct"}, blockDefault: test.blockDefault}
			r := new(router.Router)
			if err := r.Init(context.Background(), &router.Config{Rule: test.rules}, nil, ohm, nil); err != nil {
				t.Fatal(err)
			}
			f.dispatcher.ohm, f.dispatcher.router = ohm, r
			sub := f.decisions.Subscribe(4)
			defer sub.Close()

			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Name: test.inboundName, Tag: "tun"})
			if test.ctx != nil {
				ctx = test.ctx(ctx)
			}
			access := &accessCapture{}
			defer log.PushHandler(access)()
			ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{To: test.dest, Status: log.AccessAccepted})
			delay, refused := f.dispatcher.PreMatch(ctx, test.dest, test.payload)
			if refused != test.refused || refused && delay != time.Minute {
				t.Fatal("refused: ", refused, " after ", delay)
			}
			if !bytes.Equal(initial, unchanged) {
				t.Fatal("the packet was changed")
			}
			if !refused {
				// all of it is still to be told by dispatch
				if len(sub.C()) != 0 || len(access.messages) != 0 {
					t.Fatal("told about a connection that was not refused")
				}
				return
			}
			target := test.dest
			if test.target != nil {
				target = *test.target
			}
			if len(ohm.block.targets) != 1 || ohm.block.targets[0] != target {
				t.Fatal("asked about ", ohm.block.targets, ", want ", target)
			}
			select {
			case d := <-sub.C():
				if d.Via != test.via || d.OutboundTag != "block" || d.InboundTag != "tun" || d.Dropped {
					t.Fatal("wrong decision: ", d)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no decision published")
			}
			if len(access.messages) != 1 {
				t.Fatalf("%d access messages, want 1", len(access.messages))
			}
			if line := access.messages[0]; line.Detour != "tun -> block" || line.Route != test.route {
				t.Fatalf("access message: detour %q, route %q", line.Detour, line.Route)
			}
		})
	}
}

// A fake IP stands for its domain before anything is sent.
func TestPreMatchFakeDNS(t *testing.T) {
	f := newDispatcherFixture(t)
	rules, err := geodata.ParseDomainRules([]string{"full:" + routedDomain}, geodata.Domain_Substr)
	if err != nil {
		t.Fatal(err)
	}
	ohm := &preMatchManager{block: &refusingHandler{recordingHandler: recordingHandler{tag: "block"}}, direct: &recordingHandler{tag: "direct"}}
	r := new(router.Router)
	if err := r.Init(context.Background(), &router.Config{Rule: []*router.RoutingRule{{Domain: rules, TargetTag: &router.RoutingRule_Tag{Tag: "block"}}}}, nil, ohm, nil); err != nil {
		t.Fatal(err)
	}
	f.dispatcher.ohm, f.dispatcher.router = ohm, r
	for domain, want := range map[string]bool{routedDomain: true, "other.example": false} {
		dest := net.TCPDestination(f.fakeDNS.GetFakeIPForDomain(domain)[0], 443)
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "tun"})
		if _, refused := f.dispatcher.PreMatch(sniffing([]string{"fakedns"}, false, false)(ctx), dest, nil); refused != want {
			t.Fatal(domain, " refused: ", refused)
		}
	}
	if targets := ohm.block.targets; len(targets) != 1 || targets[0].Address != net.DomainAddress(routedDomain) {
		t.Fatal("asked about ", targets)
	}
}
