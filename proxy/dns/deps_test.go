package dns_test

import (
	"context"
	"testing"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/proxy/dns"
)

type defaultPolicy struct{}

func (defaultPolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }

type nopClient struct{ dnstypes.Client }

func TestNewTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	if _, err := dns.New(ctx, &dns.Config{}, dns.Deps{Policy: defaultPolicy{}}); err == nil {
		t.Fatal("a DNS outbound was built without a DNS client")
	}
	if _, err := dns.New(ctx, &dns.Config{}, dns.Deps{DNS: nopClient{}}); err == nil {
		t.Fatal("a DNS outbound was built without a policy manager")
	}
	// FakeDNS is optional.
	if _, err := dns.New(ctx, &dns.Config{}, dns.Deps{DNS: nopClient{}, Policy: defaultPolicy{}}); err != nil {
		t.Fatal(err)
	}
}
