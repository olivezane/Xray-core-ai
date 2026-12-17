package internet

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
)

// DialDeps are what DialSystem and LookupForIP take from the instance they
// dial for.
type DialDeps struct {
	// DNS resolves the domains of destinations dialed with a domain strategy.
	DNS dns.Client
	// Outbounds finds the handler a dialerProxy names.
	Outbounds outbound.Manager
	// System makes the connections. Nil means the process system dialer, see
	// UseAlternativeSystemDialer.
	System SystemDialer
}

// DialScope holds the DialDeps of one instance. An instance puts its scope in
// its context when it is created and fills it once its components exist, so
// dials made with a context of that instance never use another instance's DNS
// client or outbound manager.
type DialScope struct {
	deps atomic.Pointer[DialDeps]
}

// NewDialScope returns an empty scope: until Set, dials with it resolve no
// domains and follow no dialerProxy.
func NewDialScope() *DialScope {
	return new(DialScope)
}

// Set replaces the dependencies of the scope.
func (s *DialScope) Set(deps DialDeps) {
	s.deps.Store(&deps)
}

// Deps returns the dependencies of the scope; the zero value if it was never
// set or s is nil.
func (s *DialScope) Deps() DialDeps {
	if s == nil {
		return DialDeps{}
	}
	if deps := s.deps.Load(); deps != nil {
		return *deps
	}
	return DialDeps{}
}

type dialScopeKey struct{}

// ContextWithDialScope returns a context whose dials use scope.
func ContextWithDialScope(ctx context.Context, scope *DialScope) context.Context {
	return context.WithValue(ctx, dialScopeKey{}, scope)
}

// DialScopeFromContext returns the scope ctx carries, or nil.
func DialScopeFromContext(ctx context.Context) *DialScope {
	scope, _ := ctx.Value(dialScopeKey{}).(*DialScope)
	return scope
}

var defaultDialScope atomic.Pointer[DialScope]

// SetDefaultDialScope makes scope the one used by dials whose context carries
// none, such as dials a library caller makes with its own context, and returns
// what gives it back. Giving it back does nothing once another scope has
// replaced it, so an instance that closes after its successor started leaves
// the successor in place. A running instance claims the default while it
// runs; there is one default per process.
func SetDefaultDialScope(scope *DialScope) (release func()) {
	defaultDialScope.Store(scope)
	return func() {
		defaultDialScope.CompareAndSwap(scope, nil)
	}
}

// DefaultDialScope returns the scope set by SetDefaultDialScope, or nil.
func DefaultDialScope() *DialScope {
	return defaultDialScope.Load()
}

// dialDeps returns the dependencies for a dial with ctx: those of the scope
// ctx carries, otherwise those of the process default.
func dialDeps(ctx context.Context) DialDeps {
	scope := DialScopeFromContext(ctx)
	if scope == nil {
		scope = defaultDialScope.Load()
	}
	deps := scope.Deps()
	if deps.System == nil {
		deps.System = effectiveSystemDialer
	}
	return deps
}
