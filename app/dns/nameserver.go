package dns

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// Server is the interface for Name Server.
type Server interface {
	// Name of the Client.
	Name() string

	IsDisableCache() bool

	// QueryIP sends IP queries to its configured server.
	QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error)
}

// Client is the interface for DNS client.
type Client struct {
	id            string
	server        Server
	skipFallback  bool
	expectedIPs   geodata.IPMatcher
	unexpectedIPs geodata.IPMatcher
	actPrior      bool
	actUnprior    bool
	tag           string
	timeoutMs     time.Duration
	finalQuery    bool
	ipOption      *dns.IPOption
	checkSystem   bool
	policyID      uint32
	detail        string

	// spec is what the name server is created from. Most name servers send their
	// queries through the dispatcher, which is another feature of the instance, so
	// the server is created when the DNS feature is wired, not when it is built.
	spec *serverSpec
}

// serverSpec is everything a name server is created from except the features of
// the instance it uses.
type serverSpec struct {
	dest            net.Destination
	u               *url.URL
	disableCache    bool
	serveStale      bool
	serveExpiredTTL uint32
	clientIP        net.IP
}

func nameServerURL(dest net.Destination) (*url.URL, error) {
	if dest.Address.Family().IsDomain() {
		return url.Parse(dest.Address.Domain())
	}
	return nil, nil
}

func isLocalNameServerURL(u *url.URL) bool {
	return u != nil && strings.EqualFold(u.String(), "localhost")
}

// newServer creates the name server spec describes. dispatcher carries the
// queries of a remote server; fakeDNS answers a "fakedns" one and is nil when the
// instance has no fake DNS pool; outbounds holds the outbound a "tailscale" one
// asks.
func newServer(spec *serverSpec, dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, outbounds outbound.Manager) (Server, error) {
	dest, u := spec.dest, spec.u
	disableCache, serveStale, serveExpiredTTL, clientIP := spec.disableCache, spec.serveStale, spec.serveExpiredTTL, spec.clientIP
	if u != nil {
		switch {
		case isLocalNameServerURL(u):
			return NewLocalNameServer(), nil
		case strings.EqualFold(u.Scheme, "https"): // DNS-over-HTTPS Remote mode
			return NewDoHNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c"): // DNS-over-HTTPS h2c Remote mode
			return NewDoHNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "https+local"): // DNS-over-HTTPS Local mode
			return NewDoHNameServer(u, nil, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c+local"): // DNS-over-HTTPS h2c Local mode
			return NewDoHNameServer(u, nil, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "quic+local"): // DNS-over-QUIC Local mode
			return NewQUICNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp"): // DNS-over-TCP Remote mode
			return NewTCPNameServer(u, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp+local"): // DNS-over-TCP Local mode
			return NewTCPLocalNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tls"): // DNS-over-TLS Remote mode
			return NewTLSNameServer(u, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tls+local"): // DNS-over-TLS Local mode
			return NewTLSLocalNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp"): // UDP DNS Remote mode
			return NewUDPNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp+local"): // UDP DNS Local mode
			return NewUDPNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.String(), "fakedns"):
			if fakeDNS == nil {
				return nil, errors.New("the fakedns name server needs a fake DNS pool: add \"fakeDns\" to the \"dns\" block")
			}
			return NewFakeDNSServer(fakeDNS), nil
		case strings.EqualFold(u.Scheme, "tailscale"): // the resolver of a tailscale outbound
			return NewTailscaleNameServer(u, outbounds)
		}
	}
	if dest.Network == net.Network_Unknown {
		dest.Network = net.Network_UDP
	}
	if dest.Network == net.Network_UDP { // UDP classic DNS mode
		return NewClassicNameServer(dest, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP), nil
	}
	return nil, errors.New("No available name server could be created from ", dest)
}

// NewClient creates a DNS client managing a name server with client IP, domain rules and expected IPs.
func NewClient(
	ctx context.Context,
	ns *NameServer,
	clientIP net.IP,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	tag string,
	ipOption dns.IPOption,
	updateRules func(bool),
) (*Client, error) {
	dest := ns.Address.AsDestination()
	u, err := nameServerURL(dest)
	if err != nil {
		return nil, errors.New("failed to create nameserver").Base(err)
	}
	// New builds the domain matcher before a deferred dispatcher callback can run.
	updateRules(isLocalNameServerURL(u))

	// Establish expected IPs
	var expectedMatcher geodata.IPMatcher
	if len(ns.ExpectedIp) > 0 {
		expectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.ExpectedIp)
		if err != nil {
			return nil, errors.New("failed to create expected ip matcher").Base(err)
		}
	}

	// Establish unexpected IPs
	var unexpectedMatcher geodata.IPMatcher
	if len(ns.UnexpectedIp) > 0 {
		unexpectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.UnexpectedIp)
		if err != nil {
			return nil, errors.New("failed to create unexpected ip matcher").Base(err)
		}
	}

	if len(clientIP) > 0 {
		switch ns.Address.Address.GetAddress().(type) {
		case *net.IPOrDomain_Domain:
			errors.LogInfo(ctx, "DNS: client ", ns.Address.Address.GetDomain(), " uses clientIP ", clientIP.String())
		case *net.IPOrDomain_Ip:
			errors.LogInfo(ctx, "DNS: client ", net.IP(ns.Address.Address.GetIp()), " uses clientIP ", clientIP.String())
		}
	}

	timeoutMs := 4000 * time.Millisecond
	if ns.TimeoutMs > 0 {
		timeoutMs = time.Duration(ns.TimeoutMs) * time.Millisecond
	}

	return &Client{
		id:            ns.Id,
		detail:        describeNameServer(ns),
		skipFallback:  ns.SkipFallback,
		expectedIPs:   expectedMatcher,
		unexpectedIPs: unexpectedMatcher,
		actPrior:      ns.ActPrior,
		actUnprior:    ns.ActUnprior,
		tag:           tag,
		timeoutMs:     timeoutMs,
		finalQuery:    ns.FinalQuery,
		ipOption:      &ipOption,
		checkSystem:   ns.QueryStrategy == QueryStrategy_USE_SYS,
		policyID:      ns.PolicyID,
		spec: &serverSpec{
			dest:            dest,
			u:               u,
			disableCache:    disableCache,
			serveStale:      serveStale,
			serveExpiredTTL: serveExpiredTTL,
			clientIP:        clientIP,
		},
	}, nil
}

// connect creates the name server of the client from what NewClient kept. A
// client that already has one, the built-in localhost client, is left alone.
func (c *Client) connect(dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, outbounds outbound.Manager) error {
	if c.server != nil {
		return nil
	}
	server, err := newServer(c.spec, dispatcher, fakeDNS, outbounds)
	if err != nil {
		return errors.New("failed to create nameserver").Base(err)
	}
	c.server = server
	c.spec = nil
	return nil
}

// describeNameServer renders the config knobs that change how this client
// answers, so tools can show why a domain picks it or falls back past it.
func describeNameServer(ns *NameServer) string {
	var parts []string
	if len(ns.Tag) > 0 {
		parts = append(parts, "tag="+ns.Tag)
	}
	if len(ns.ExpectedIp) > 0 {
		parts = append(parts, "expectIPs="+joinIPRules(ns.ExpectedIp))
	}
	if len(ns.UnexpectedIp) > 0 {
		parts = append(parts, "unexpectIPs="+joinIPRules(ns.UnexpectedIp))
	}
	if ns.SkipFallback {
		parts = append(parts, "skipFallback")
	}
	if ns.FinalQuery {
		parts = append(parts, "finalQuery")
	}
	if ns.QueryStrategy != QueryStrategy_USE_IP {
		parts = append(parts, "queryStrategy="+ns.QueryStrategy.String())
	}
	return strings.Join(parts, " ")
}

func joinIPRules(rules []*geodata.IPRule) string {
	ss := make([]string, len(rules))
	for i, rule := range rules {
		ss[i] = geodata.FormatIPRule(rule)
	}
	return strings.Join(ss, ",")
}

// Describe returns the client name with its config knobs, if any.
func (c *Client) Describe() string {
	if c.detail == "" {
		return c.Name()
	}
	return c.Name() + " (" + c.detail + ")"
}

// Name returns the server name the client manages.
func (c *Client) Name() string {
	return c.server.Name()
}

// QueryIP sends DNS query to the name server with the client's IP.
func (c *Client) QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	if c.checkSystem {
		supportIPv4, supportIPv6 := utils.CheckRoutes()
		option.IPv4Enable = option.IPv4Enable && supportIPv4
		option.IPv6Enable = option.IPv6Enable && supportIPv6
	} else {
		option.IPv4Enable = option.IPv4Enable && c.ipOption.IPv4Enable
		option.IPv6Enable = option.IPv6Enable && c.ipOption.IPv6Enable
	}

	if !option.IPv4Enable && !option.IPv6Enable {
		return nil, 0, dns.ErrEmptyResponse
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeoutMs)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: c.tag})
	ips, ttl, err := c.server.QueryIP(ctx, domain, option)
	cancel()

	if err != nil {
		return nil, 0, err
	}

	if len(ips) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}

	if c.expectedIPs != nil && !c.actPrior {
		ips, _ = c.expectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " expectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, dns.ErrEmptyResponse
		}
	}

	if c.unexpectedIPs != nil && !c.actUnprior {
		_, ips = c.unexpectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " unexpectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, dns.ErrEmptyResponse
		}
	}

	if c.expectedIPs != nil && c.actPrior {
		ipsNew, _ := c.expectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " priorIPs ", ips, " matched at server ", c.Name())
		}
	}

	if c.unexpectedIPs != nil && c.actUnprior {
		_, ipsNew := c.unexpectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " unpriorIPs ", ips, " matched at server ", c.Name())
		}
	}

	return ips, ttl, nil
}

func ResolveIpOptionOverride(queryStrategy QueryStrategy, ipOption dns.IPOption) dns.IPOption {
	switch queryStrategy {
	case QueryStrategy_USE_IP:
		return ipOption
	case QueryStrategy_USE_SYS:
		return ipOption
	case QueryStrategy_USE_IP4:
		return dns.IPOption{
			IPv4Enable: ipOption.IPv4Enable,
			IPv6Enable: false,
			FakeEnable: false,
		}
	case QueryStrategy_USE_IP6:
		return dns.IPOption{
			IPv4Enable: false,
			IPv6Enable: ipOption.IPv6Enable,
			FakeEnable: false,
		}
	default:
		return ipOption
	}
}
