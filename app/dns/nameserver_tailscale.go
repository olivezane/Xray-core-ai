package dns

import (
	"context"
	"net/url"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

// TailnetResolver is an outbound that answers DNS queries the way its tailnet
// does: the tailscale outbound, whose node resolves MagicDNS names, the split DNS
// routes of the tailnet and its global nameservers, as 100.100.100.100 would.
// It is an interface so that this package does not depend on Tailscale.
type TailnetResolver interface {
	// QueryDNS sends a query of the type qtype ("A" or "AAAA") for name and
	// returns the raw DNS response. The name server asks for both types at
	// once, so it must be safe for concurrent use.
	QueryDNS(ctx context.Context, name string, qtype string) ([]byte, error)
}

// TailscaleNameServer asks the tailscale outbound of a tag. "tailscale://tailnet"
// asks the outbound tagged "tailnet".
type TailscaleNameServer struct {
	tag       string
	outbounds outbound.Manager
}

// NewTailscaleNameServer creates the name server of a "tailscale://<tag>" address.
// The outbound is looked up at each query: the outbounds are created after the
// DNS feature, and the API may replace one.
func NewTailscaleNameServer(u *url.URL, outbounds outbound.Manager) (*TailscaleNameServer, error) {
	tag := u.Host
	if tag == "" {
		return nil, errors.New("a tailscale name server names the tag of a tailscale outbound: tailscale://<tag>")
	}
	if outbounds == nil {
		return nil, errors.New("the tailscale name server needs the outbound manager")
	}
	errors.LogInfo(context.Background(), "DNS: created tailscale client for outbound ", tag)
	return &TailscaleNameServer{tag: tag, outbounds: outbounds}, nil
}

// Name implements Server.
func (s *TailscaleNameServer) Name() string {
	return "tailscale://" + s.tag
}

// IsDisableCache implements Server. The node keeps the names of the tailnet in
// memory and follows its changes; a cache here would only answer from an older
// network map.
func (s *TailscaleNameServer) IsDisableCache() bool {
	return true
}

func (s *TailscaleNameServer) resolver() (TailnetResolver, error) {
	h := s.outbounds.GetHandler(s.tag)
	if h == nil {
		return nil, errors.New("no outbound is tagged ", s.tag)
	}
	if p, ok := h.(*proxymanoutbound.Handler); ok {
		if r, ok := p.Proxy.(TailnetResolver); ok {
			return r, nil
		}
	}
	return nil, errors.New("outbound ", s.tag, " is not a tailscale outbound")
}

// QueryIP implements Server.
func (s *TailscaleNameServer) QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	start := time.Now()
	ips, ttl, err := s.queryIP(ctx, domain, option)
	if err != nil {
		errors.LogInfoInner(ctx, err, s.Name(), " failed to resolve ", domain)
	} else {
		errors.LogInfo(ctx, s.Name(), " got answer: ", domain, " -> ", ips)
	}
	log.Record(&log.DNSLog{Server: s.Name(), Domain: domain, Result: ips, Status: log.DNSQueried, Elapsed: time.Since(start), Error: err})
	return ips, ttl, err
}

func (s *TailscaleNameServer) queryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	r, err := s.resolver()
	if err != nil {
		return nil, 0, err
	}

	var types []string
	if option.IPv4Enable {
		types = append(types, "A")
	}
	if option.IPv6Enable {
		types = append(types, "AAAA")
	}
	if len(types) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}

	type result struct {
		ips []net.IP
		ttl int32
		err error
	}
	results := make(chan result, len(types))
	for _, qtype := range types {
		go func() {
			payload, err := r.QueryDNS(ctx, domain, qtype)
			if err != nil {
				results <- result{err: err}
				return
			}
			record, err := parseResponse(payload, nil)
			if err != nil {
				results <- result{err: err}
				return
			}
			ips, ttl, err := record.getIPs()
			results <- result{ips: ips, ttl: ttl, err: err}
		}()
	}

	var ips []net.IP
	var ttl int32
	var firstErr error
	for range types {
		res := <-results
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		ips = append(ips, res.ips...)
		if ttl == 0 || res.ttl < ttl {
			ttl = res.ttl
		}
	}
	if len(ips) == 0 {
		if firstErr == nil {
			firstErr = dns.ErrEmptyResponse
		}
		return nil, 0, firstErr
	}
	if ttl < 1 {
		ttl = 1
	}
	return ips, uint32(ttl), nil
}
