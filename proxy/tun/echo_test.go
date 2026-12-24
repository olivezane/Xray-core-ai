package tun

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

func echoMessage(id, sequence uint16) []byte {
	m := append(make([]byte, 8), "payload"...)
	m[0] = 8
	binary.BigEndian.PutUint16(m[4:], id)
	binary.BigEndian.PutUint16(m[6:], sequence)
	return m
}

// Requests are answered by where they are sent to, as ones of the ping they are from, by the TUN, or by nobody.
func TestEchoForwarder(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	conn, err := internet.DialEcho(context.Background(), netip.Addr{}, loopback, nil)
	if err != nil {
		t.Skip(err)
	}
	conn.Write(echoMessage(1, 1))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 100))
	if conn.Close(); err != nil {
		t.Skip("this host does not answer pings: ", err)
	}
	if conn.Write(echoMessage(1, 1)) == nil {
		t.Fatal("sent on a closed socket")
	}
	direct, local, nobody := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &echoForwarder{ctx: ctx, idle: 200 * time.Millisecond, decide: func(_, destination netip.Addr) echoWay {
		switch destination {
		case direct:
			return echoWay{destination: loopback}
		case local:
			return echoWay{local: true}
		}
		return echoWay{}
	}}
	source := netip.MustParseAddr("10.0.0.1")
	for _, destination := range []netip.Addr{direct, local, nobody} {
		replies := make(chan []byte, 10)
		for sequence := range uint16(3) {
			if !f.handle(source, destination, echoMessage(77, sequence), func(m []byte) { replies <- append([]byte(nil), m...) }) {
				t.Fatal("not taken")
			}
		}
		for sequence := range uint16(3) {
			select {
			case m := <-replies:
				if binary.BigEndian.Uint16(m[4:]) != 77 || binary.BigEndian.Uint16(m[6:]) != sequence || string(m[8:]) != "payload" || destination == nobody {
					t.Fatal("reply from ", destination, ": ", m)
				}
				// that of loopback is a real one
				if want := byte(8); destination == local && m[0] != want || destination == direct && m[0] != 0 {
					t.Fatal("reply from ", destination, " has type ", m[0])
				}
			case <-time.After(150 * time.Millisecond):
				if destination != nobody {
					t.Fatal("no reply from ", destination)
				}
			}
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		n := len(f.flows)
		f.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(n, " flows are left")
		}
	}
	// no more than there may be, whoever asks
	for id := range uint16(echoFlowsMost + 10) {
		f.handle(source, nobody, echoMessage(id, 0), nil)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.flows) > echoFlowsMost {
		t.Error(len(f.flows), " flows")
	}
}

type echoOutbound struct {
	proxy, sender proto.Message
}

func (o *echoOutbound) Start() error                        { return nil }
func (o *echoOutbound) Close() error                        { return nil }
func (o *echoOutbound) Tag() string                         { return "test" }
func (o *echoOutbound) Dispatch(context.Context, *buf.Link) {}
func (o *echoOutbound) ProxySettings() *serial.TypedMessage { return serial.ToTypedMessage(o.proxy) }

func (o *echoOutbound) SenderSettings() *serial.TypedMessage { return serial.ToTypedMessage(o.sender) }

// echoRouting sends what is for one address, or one domain, to an outbound, and leaves the rest to the default one
type echoRouting struct {
	routed    outbound.Handler
	byDefault outbound.Handler
}

type echoRoute struct{ routing.Route }

func (echoRoute) GetOutboundTag() string { return "routed" }

func (r *echoRouting) EvaluateRoute(ctx routing.Context) (routing.Route, error) {
	ips := ctx.GetTargetIPs()
	if ctx.GetTargetDomain() == "example.com" || len(ips) == 1 && ips[0].String() == "192.0.2.1" {
		return echoRoute{}, nil
	}
	return nil, common.ErrNoClue
}
func (r *echoRouting) GetHandler(string) outbound.Handler  { return r.routed }
func (r *echoRouting) GetDefaultHandler() outbound.Handler { return r.byDefault }

type echoDNS struct{}

func (echoDNS) LookupIP(_ context.Context, domain string, option dnstypes.IPOption) ([]net.IP, uint32, error) {
	if domain != "example.com" || !option.IPv4Enable || option.IPv6Enable {
		return nil, 0, dnstypes.ErrEmptyResponse
	}
	return []net.IP{{203, 0, 113, 9}}, 60, nil
}

func (echoDNS) GetFakeIPForDomain(string) []net.Address              { return nil }
func (echoDNS) GetFakeIPForDomain3(string, bool, bool) []net.Address { return nil }
func (echoDNS) IsIPInIPPool(ip net.Address) bool                     { return ip.IP()[0] == 198 }
func (echoDNS) GetDomainFromFakeDNS(ip net.Address) string {
	switch ip.String() {
	case "198.18.0.1":
		return "example.com"
	case "198.18.0.2":
		return "example.org"
	}
	return ""
}

func TestEchoWay(t *testing.T) {
	routed, fake := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.18.0.1")
	direct := &echoOutbound{&freedom.Config{}, &proxyman.SenderConfig{}}
	proxied := &echoOutbound{&dns.Config{}, &proxyman.SenderConfig{}}
	blocked := &echoOutbound{&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block}}}, &proxyman.SenderConfig{}}
	sender := func(config *proxyman.SenderConfig) *echoOutbound {
		return &echoOutbound{&freedom.Config{}, config}
	}
	sockopt := func(config *internet.SocketConfig) *echoOutbound {
		return sender(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{SocketSettings: config}})
	}
	local, nobody := echoWay{local: true}, echoWay{}
	for _, test := range []struct {
		name        string
		routing     *echoRouting
		destination netip.Addr
		want        echoWay
	}{
		{"direct", &echoRouting{direct, proxied}, routed, echoWay{destination: routed}},
		{"proxied", &echoRouting{proxied, direct}, routed, local},
		{"blocked", &echoRouting{blocked, direct}, routed, nobody},
		{"no such outbound", &echoRouting{nil, direct}, routed, nobody},
		{"by default", &echoRouting{proxied, direct}, netip.MustParseAddr("2001:db8::1"), echoWay{destination: netip.MustParseAddr("2001:db8::1")}},
		{"the TUN itself", &echoRouting{direct, direct}, netip.MustParseAddr("10.7.0.2"), local},
		{"on the link of the TUN", &echoRouting{direct, direct}, netip.MustParseAddr("169.254.10.2"), local},
		{"fake address", &echoRouting{direct, proxied}, fake, echoWay{destination: netip.MustParseAddr("203.0.113.9")}},
		{"fake address of a proxied domain", &echoRouting{proxied, direct}, fake, local},
		{"fake address without an address", &echoRouting{direct, direct}, netip.MustParseAddr("198.18.0.2"), nobody},
		{"fake address of nothing", &echoRouting{direct, direct}, netip.MustParseAddr("198.18.0.3"), local},
		{"redirected", &echoRouting{&echoOutbound{&freedom.Config{DestinationOverride: &freedom.DestinationOverride{
			Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP)},
		}}, &proxyman.SenderConfig{}}, direct}, routed, local},
		{"by another outbound", &echoRouting{sockopt(&internet.SocketConfig{DialerProxy: "other"}), direct}, routed, local},
		{
			"with a source", &echoRouting{sender(&proxyman.SenderConfig{Via: net.NewIPOrDomain(net.ParseAddress("203.0.113.2"))}), direct}, routed,
			echoWay{source: netip.MustParseAddr("203.0.113.2"), destination: routed},
		},
		{"with a source of the other family", &echoRouting{sender(&proxyman.SenderConfig{Via: net.NewIPOrDomain(net.ParseAddress("2001:db8::2"))}), direct}, routed, local},
	} {
		h := &Handler{ctx: t.Context(), config: &Config{Gateway: []string{"10.7.0.1/30"}}, deps: Deps{Router: test.routing, DNS: echoDNS{}, FakeDNS: echoDNS{}, Outbounds: test.routing}}
		if got := h.echoWay(netip.MustParseAddr("10.7.0.1"), test.destination); got != test.want {
			t.Errorf("%s: %+v, want %+v", test.name, got, test.want)
		}
	}

	h := &Handler{ctx: t.Context(), config: &Config{}, deps: Deps{Outbounds: &echoRouting{byDefault: sockopt(&internet.SocketConfig{Mark: 7})}}}
	if way := h.echoWay(netip.MustParseAddr("10.7.0.1"), routed); way.local || way.sockopt.GetMark() != 7 {
		t.Errorf("without a router: %+v", way)
	}

	// what may not open a connection sends no pings either
	h.SetFlowAdmission(func(source, destination net.Destination) bool {
		return source.Address.String() != "10.7.0.1" || destination != net.TCPDestination(net.ParseAddress("192.0.2.1"), echoPort)
	})
	if way := h.echoWay(netip.MustParseAddr("10.7.0.1"), routed); way != nobody {
		t.Errorf("not admitted: %+v", way)
	}
	if way := h.echoWay(netip.MustParseAddr("10.7.0.5"), routed); way.destination != routed {
		t.Errorf("admitted: %+v", way)
	}
}
