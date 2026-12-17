package internet

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/net"
)

type fixedDNS struct {
	dns.Client
	ip net.IP
}

func (f fixedDNS) LookupIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	return []net.IP{f.ip}, 0, nil
}

func scopeWithIP(ip string) *DialScope {
	scope := NewDialScope()
	scope.Set(DialDeps{DNS: fixedDNS{ip: net.ParseIP(ip)}})
	return scope
}

func lookup(t *testing.T, ctx context.Context) string {
	t.Helper()
	ips, err := LookupForIP(ctx, "example.com", DomainStrategy_USE_IP, nil)
	if err != nil {
		return "error: " + err.Error()
	}
	return ips[0].String()
}

func TestDialScopeOfContextWinsOverDefault(t *testing.T) {
	release := SetDefaultDialScope(scopeWithIP("192.0.2.1"))
	defer release()

	if got := lookup(t, context.Background()); got != "192.0.2.1" {
		t.Fatalf("without a scope in the context: %s, want the default's 192.0.2.1", got)
	}
	ctx := ContextWithDialScope(context.Background(), scopeWithIP("192.0.2.2"))
	if got := lookup(t, ctx); got != "192.0.2.2" {
		t.Fatalf("with a scope in the context: %s, want 192.0.2.2", got)
	}
}

func TestReleasingDefaultDialScope(t *testing.T) {
	first := scopeWithIP("192.0.2.1")
	releaseFirst := SetDefaultDialScope(first)
	second := scopeWithIP("192.0.2.2")
	releaseSecond := SetDefaultDialScope(second)

	// The first instance closing after the second started leaves the second.
	releaseFirst()
	if DefaultDialScope() != second {
		t.Fatal("releasing a replaced default took the default away from its successor")
	}
	releaseSecond()
	if DefaultDialScope() != nil {
		t.Fatal("the default was kept after it was released")
	}
	if got := lookup(t, context.Background()); !strings.HasSuffix(got, "DNS client not initialized") {
		t.Fatalf("lookup without any scope: %s", got)
	}
}

func TestEmptyScopeDoesNotFallBackToDefault(t *testing.T) {
	release := SetDefaultDialScope(scopeWithIP("192.0.2.1"))
	defer release()

	// A context of an instance that closed, or is not built yet, must not
	// borrow another instance's DNS client.
	ctx := ContextWithDialScope(context.Background(), NewDialScope())
	if got := lookup(t, ctx); !strings.HasSuffix(got, "DNS client not initialized") {
		t.Fatalf("lookup with an empty scope: %s", got)
	}
}
