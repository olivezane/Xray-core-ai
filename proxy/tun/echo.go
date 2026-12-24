package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	goerrors "errors"
	gonet "net"
	"net/netip"
	"sync"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/proxyman"
	routingsession "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
)

// EchoHandler is a ConnectionHandler that has echo requests answered by who they are for.
type EchoHandler interface {
	// HandleEcho takes an echo request, with its ICMP header, which it may not keep. It gives what is to be sent back to
	// reply, whenever that comes. If it returns false, the stack answers in the place of the destination
	HandleEcho(source, destination netip.Addr, message []byte, reply func(message []byte)) bool
}

const (
	// echoFlowsMost is how many flows of echo requests there can be. Requests of others are dropped
	echoFlowsMost = 256
	// echoQueue is how many requests of a flow can wait to be sent
	echoQueue = 16
	// echoIdle is how long a flow is kept after its last request, and how long its reply is waited for
	echoIdle = 30 * time.Second
)

// echoWay is what becomes of the echo requests to a destination
type echoWay struct {
	// local is set if the stack answers. Without it and without a destination nobody does
	local       bool
	source      netip.Addr
	destination netip.Addr
	sockopt     *internet.SocketConfig
}

// echoFlow is what the requests of one ping have in common
type echoFlow struct {
	src, dst netip.Addr
	id       uint16
}

type echoRequest struct {
	message []byte
	reply   func(message []byte)
}

// echoForwarder sends echo requests out to where they go if decide finds a way
type echoForwarder struct {
	ctx    context.Context
	decide func(source, destination netip.Addr) echoWay
	// idle is echoIdle, but for tests
	idle time.Duration

	mu    sync.Mutex
	flows map[echoFlow]chan echoRequest
}

func (f *echoForwarder) handle(source, destination netip.Addr, message []byte, reply func(message []byte)) bool {
	key := echoFlow{source, destination, binary.BigEndian.Uint16(message[4:])}
	f.mu.Lock()
	defer f.mu.Unlock()
	requests := f.flows[key]
	if requests == nil {
		if len(f.flows) >= echoFlowsMost {
			return true
		}
		requests = make(chan echoRequest, echoQueue)
		if f.flows == nil {
			f.flows = make(map[echoFlow]chan echoRequest)
		}
		f.flows[key] = requests
		// what decides may take a while, and the packets of others wait for this one
		go f.run(key, requests)
	}
	select {
	case requests <- echoRequest{bytes.Clone(message), reply}:
	default:
	}
	return true
}

// run takes the requests of one flow until there are no more for a while
func (f *echoForwarder) run(key echoFlow, requests chan echoRequest) {
	way := f.decide(key.src, key.dst)
	var conn *internet.EchoConn
	if way.destination.IsValid() && !way.local && f.ctx.Err() == nil {
		var err error
		if conn, err = internet.DialEcho(f.ctx, way.source, way.destination, way.sockopt); err != nil {
			errors.LogWarningInner(f.ctx, err, "[tun] no echo requests can be sent to ", way.destination, ", they are answered here")
			way.local = true
		} else {
			defer conn.Close()
		}
	}
	reading := false
	timer := time.NewTimer(f.idle)
	defer timer.Stop()
	for {
		select {
		case r := <-requests:
			timer.Reset(f.idle)
			if way.local {
				r.reply(r.message)
			} else if conn != nil {
				if !reading {
					reading = true
					go readEcho(conn, key.id, r.reply)
				}
				if err := conn.Write(r.message); err != nil {
					errors.LogDebugInner(f.ctx, err, "[tun] failed to send an echo request to ", way.destination)
				}
			}
		case <-timer.C:
			f.mu.Lock()
			if len(requests) == 0 {
				delete(f.flows, key)
				f.mu.Unlock()
				return
			}
			f.mu.Unlock()
			timer.Reset(f.idle)
		case <-f.ctx.Done():
			f.mu.Lock()
			delete(f.flows, key)
			f.mu.Unlock()
			return
		}
	}
}

// readEcho gives the replies that come on conn to reply, as ones to requests with the identifier id, until it is closed
func readEcho(conn *internet.EchoConn, id uint16, reply func(message []byte)) {
	b := buf.NewWithSize(1 << 16)
	defer b.Release()
	room := b.Extend(b.Cap())
	for failed := 0; failed < 10; {
		message, err := conn.Read(room)
		if err != nil {
			if goerrors.Is(err, gonet.ErrClosed) {
				return
			}
			// the system reports on one of the requests
			failed++
			continue
		}
		failed = 0
		binary.BigEndian.PutUint16(message[4:], id)
		reply(message)
	}
}

// HandleEcho implements EchoHandler
func (t *Handler) HandleEcho(source, destination netip.Addr, message []byte, reply func(message []byte)) bool {
	if t.echo == nil {
		return false
	}
	return t.echo.handle(source, destination, message, reply)
}

// echoPort is the port that decides about echo requests: they go the way of a TCP connection to it. Routing has no
// rules for ICMP, and what sends the web through a proxy does not want its addresses to be pinged past it.
const echoPort = 443

// echoWay routes an echo request like a connection to its destination. It goes out if that would, through a freedom
// outbound, by the interface and with the address and mark of that. Nobody answers if that would be blocked. What would
// go through a proxy is answered here: they carry no ICMP.
func (t *Handler) echoWay(source, destination netip.Addr) echoWay {
	local := echoWay{local: true}
	for _, gateway := range t.config.Gateway {
		if prefix, err := netip.ParsePrefix(gateway); err == nil && prefix.Contains(destination) {
			// the TUN itself
			return local
		}
	}
	if destination.IsLinkLocalUnicast() {
		// on the link of the TUN, as its own address is where there is no gateway
		return local
	}

	from, to := net.TCPDestination(net.IPAddress(source.AsSlice()), 0), net.TCPDestination(net.IPAddress(destination.AsSlice()), echoPort)
	if admit := t.flowAdmission.Load(); admit != nil && !(*admit)(from, to) {
		return echoWay{}
	}

	address := to.Address
	if fake, ok := t.deps.FakeDNS.(dns.FakeDNSEngineRev0); ok && fake.IsIPInIPPool(address) {
		domain := fake.GetDomainFromFakeDNS(address)
		if domain == "" {
			return local
		}
		address = net.DomainAddress(domain)
	}

	// what HandleConnection gives a connection, as far as routing goes by it
	ctx := session.ContextWithInbound(c.ContextWithID(t.ctx, session.NewID()), &session.Inbound{
		Name: "tun", Tag: t.tag, Source: from, User: &protocol.MemoryUser{Level: t.config.UserLevel},
	})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: to, Target: net.TCPDestination(address, echoPort)}})
	if t.deps.Outbounds == nil {
		return local
	}
	handler := t.deps.Outbounds.GetDefaultHandler()
	if t.deps.Router != nil {
		// as the dispatcher does: what no rule matches takes the default outbound
		if route, err := t.deps.Router.EvaluateRoute(routingsession.AsRoutingContext(ctx)); err == nil {
			handler = t.deps.Outbounds.GetHandler(route.GetOutboundTag())
		}
	}
	if handler == nil {
		return echoWay{}
	}

	message := handler.ProxySettings()
	if message == nil {
		return local
	}
	settings, err := message.GetInstance()
	if err != nil {
		return local
	}
	config, ok := settings.(*freedom.Config)
	if !ok || config.GetDestinationOverride().GetServer().GetAddress() != nil {
		return local
	}
	way := echoWay{destination: destination}
	if message := handler.SenderSettings(); message != nil {
		settings, err := message.GetInstance()
		if err != nil {
			return local
		}
		if sender, ok := settings.(*proxyman.SenderConfig); ok {
			way.sockopt = sender.GetStreamSettings().GetSocketSettings()
			if way.sockopt.GetDialerProxy() != "" {
				return local
			}
			if via := sender.GetVia(); via != nil {
				source, ok := netip.AddrFromSlice(via.GetIp())
				if !ok || sender.GetViaCidr() != "" || source.Unmap().Is4() != destination.Is4() {
					return local
				}
				way.source = source.Unmap()
			}
		}
	}
	if address.Family().IsDomain() {
		if t.deps.DNS == nil {
			return local
		}
		ips, _, err := t.deps.DNS.LookupIP(ctx, address.Domain(), dns.IPOption{IPv4Enable: destination.Is4(), IPv6Enable: destination.Is6()})
		if err != nil || len(ips) == 0 {
			errors.LogInfoInner(ctx, err, "[tun] no address of ", address.Domain(), " to send echo requests to")
			return echoWay{}
		}
		way.destination, _ = netip.AddrFromSlice(ips[0])
		way.destination = way.destination.Unmap()
		address = net.IPAddress(ips[0])
	}
	if freedom.FirewallRuleVerdict(config, "tun", net.Network_TCP, address, echoPort).Block {
		return echoWay{}
	}
	errors.LogInfo(ctx, "[tun] echo requests from ", source, " to ", way.destination, " go out by [", handler.Tag(), "]")
	return way
}
