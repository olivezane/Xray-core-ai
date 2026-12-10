package internet_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	. "github.com/xtls/xray-core/transport/internet"
)

// fixedDNS answers every query with one address.
type fixedDNS struct{ ip net.IP }

func (*fixedDNS) Type() any    { return dns.ClientType() }
func (*fixedDNS) Start() error { return nil }
func (*fixedDNS) Close() error { return nil }
func (d *fixedDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return []net.IP{d.ip}, 600, nil
}

// TestLookupForIPUsesTheDNSOfItsContext pins that a dial resolves with the DNS
// of the instance its context belongs to. These used to be process globals that
// the last instance built overwrote, so two instances in one process resolved
// through each other.
func TestLookupForIPUsesTheDNSOfItsContext(t *testing.T) {
	a := ContextWithDialerDeps(context.Background(), &DialerDeps{DNS: &fixedDNS{ip: net.IP{10, 0, 0, 1}}})
	b := ContextWithDialerDeps(context.Background(), &DialerDeps{DNS: &fixedDNS{ip: net.IP{10, 0, 0, 2}}})

	for _, tc := range []struct {
		ctx  context.Context
		want string
	}{{a, "10.0.0.1"}, {b, "10.0.0.2"}} {
		ips, err := LookupForIP(tc.ctx, "example.com", DomainStrategy_USE_IP, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 1 || ips[0].String() != tc.want {
			t.Fatalf("resolved %v, want %s", ips, tc.want)
		}
	}

	if _, err := LookupForIP(context.Background(), "example.com", DomainStrategy_USE_IP, nil); err == nil {
		t.Fatal("a context without an instance resolved anyway")
	}
}
