package dns_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	. "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// fakeTailnet answers like the resolver of a tailscale node: names maps a name
// to its records, and any other name is NXDOMAIN.
type fakeTailnet struct {
	names map[string][]dnsmessage.Resource
	asked []string
}

func (f *fakeTailnet) Process(context.Context, *transport.Link, internet.Dialer) error { return nil }

func (f *fakeTailnet) QueryDNS(_ context.Context, name, qtype string) ([]byte, error) {
	f.asked = append(f.asked, name+" "+qtype)
	want := dnsmessage.TypeA
	if qtype == "AAAA" {
		want = dnsmessage.TypeAAAA
	}
	h := dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeSuccess}
	records, ok := f.names[name]
	if !ok {
		h.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, h)
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: want, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, r := range records {
		if r.Header.Type != want {
			continue
		}
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			b.AResource(r.Header, *body)
		case *dnsmessage.AAAAResource:
			b.AAAAResource(r.Header, *body)
		}
	}
	return b.Finish()
}

type outboundOf struct {
	outbound.Handler
	p proxy.Outbound
}

func (o outboundOf) GetOutbound() proxy.Outbound { return o.p }

type outboundTable struct {
	outbound.Manager
	handlers map[string]outbound.Handler
}

func (m outboundTable) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }

type notTailscale struct{}

func (notTailscale) Process(context.Context, *transport.Link, internet.Dialer) error { return nil }

func record(name string, ttl uint32, ip string) dnsmessage.Resource {
	addr := net.ParseIP(ip)
	h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: ttl}
	if v4 := addr.To4(); v4 != nil {
		h.Type = dnsmessage.TypeA
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte(v4)}}
	}
	h.Type = dnsmessage.TypeAAAA
	return dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: [16]byte(addr.To16())}}
}

func newTailscaleServer(t *testing.T, address string, handlers map[string]outbound.Handler) *TailscaleNameServer {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewTailscaleNameServer(u, outboundTable{handlers: handlers})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTailscaleNameServer(t *testing.T) {
	tailnet := &fakeTailnet{names: map[string][]dnsmessage.Resource{
		"nas.example.ts.net": {
			record("nas.example.ts.net", 600, "100.64.0.7"),
			record("nas.example.ts.net", 300, "fd7a:115c:a1e0::7"),
		},
	}}
	s := newTailscaleServer(t, "tailscale://tailnet", map[string]outbound.Handler{
		"tailnet": outboundOf{p: tailnet},
		"direct":  outboundOf{p: notTailscale{}},
	})
	if s.Name() != "tailscale://tailnet" {
		t.Fatalf("name %q", s.Name())
	}
	both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}

	t.Run("A and AAAA", func(t *testing.T) {
		ips, ttl, err := s.QueryIP(context.Background(), "nas.example.ts.net", both)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, ip := range ips {
			got[ip.String()] = true
		}
		if len(ips) != 2 || !got["100.64.0.7"] || !got["fd7a:115c:a1e0::7"] {
			t.Fatalf("got %v", ips)
		}
		// The shorter TTL of the two answers holds for both.
		if ttl == 0 || ttl > 300 {
			t.Fatalf("ttl %d", ttl)
		}
	})

	t.Run("only the families asked for", func(t *testing.T) {
		tailnet.asked = nil
		ips, _, err := s.QueryIP(context.Background(), "nas.example.ts.net", dns.IPOption{IPv4Enable: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 1 || ips[0].String() != "100.64.0.7" {
			t.Fatalf("got %v", ips)
		}
		if strings.Join(tailnet.asked, ",") != "nas.example.ts.net A" {
			t.Fatalf("asked %v", tailnet.asked)
		}
	})

	t.Run("NXDOMAIN", func(t *testing.T) {
		_, _, err := s.QueryIP(context.Background(), "nope.example.ts.net", both)
		var rcode dns.RCodeError
		if !errors.As(err, &rcode) || uint16(rcode) != uint16(dnsmessage.RCodeNameError) {
			t.Fatalf("got %v, want NXDOMAIN", err)
		}
	})

	t.Run("not a tailscale outbound", func(t *testing.T) {
		s := newTailscaleServer(t, "tailscale://direct", map[string]outbound.Handler{"direct": outboundOf{p: notTailscale{}}})
		if _, _, err := s.QueryIP(context.Background(), "nas.example.ts.net", both); err == nil || !strings.Contains(err.Error(), "not a tailscale outbound") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("no such outbound", func(t *testing.T) {
		s := newTailscaleServer(t, "tailscale://gone", nil)
		if _, _, err := s.QueryIP(context.Background(), "nas.example.ts.net", both); err == nil || !strings.Contains(err.Error(), "no outbound is tagged") {
			t.Fatalf("got %v", err)
		}
	})

	if _, err := NewTailscaleNameServer(&url.URL{Scheme: "tailscale"}, outboundTable{}); err == nil {
		t.Fatal("a tailscale name server without a tag was created")
	}
}
