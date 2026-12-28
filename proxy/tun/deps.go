package tun

import (
	"context"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy"
)

// RouteEvaluator tells which outbound a request would take, without the
// side effects of routing it.
type RouteEvaluator interface {
	EvaluateRoute(ctx *router.Context) (*router.Route, error)
}

// OutboundFinder finds an outbound handler by its tag, and the one that takes what no routing rule matches.
type OutboundFinder interface {
	GetHandler(tag string) outbound.Handler
	GetDefaultHandler() outbound.Handler
}

// Deps are what a TUN inbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the idle timeout of the inbound's user level.
	Policy proxy.PolicyManager
	// Dispatcher routes the connections the interface captures.
	Dispatcher routing.Dispatcher
	// DNS, Router and Outbounds are checked before the system resolver is
	// pointed at the interface: the takeover is refused unless queries to it
	// would reach a DNS outbound. Without them it is refused. With
	// forward_echo they decide where echo requests go, too.
	DNS       dnstypes.Client
	Router    RouteEvaluator
	Outbounds OutboundFinder
	// FakeDNS tells which domain an echo request is for. It may be nil.
	FakeDNS dnstypes.FakeDNSEngine
}

type systemDNSDepsKey struct{}

// systemDNSDeps are what the system resolver takeover check needs to route a
// query as the inbound would.
type systemDNSDeps struct {
	Deps
	// userLevel is that of the inbound's connections: rules may match on it.
	userLevel uint32
}

// contextWithSystemDNSDeps passes the dependencies of the system resolver
// takeover check down to the platform code that runs it.
func contextWithSystemDNSDeps(ctx context.Context, deps Deps, userLevel uint32) context.Context {
	return context.WithValue(ctx, systemDNSDepsKey{}, systemDNSDeps{Deps: deps, userLevel: userLevel})
}

func systemDNSDepsFromContext(ctx context.Context) systemDNSDeps {
	deps, _ := ctx.Value(systemDNSDepsKey{}).(systemDNSDeps)
	return deps
}
