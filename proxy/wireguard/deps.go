package wireguard

import (
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy"
)

// Deps are what a WireGuard inbound or outbound takes from the instance it
// runs in.
type Deps struct {
	// Policy gives the timeouts and buffer size of a user level.
	Policy proxy.PolicyManager
	// DNS resolves the peer endpoints of an outbound.
	DNS dnstypes.Client
	// Dispatcher routes the connections an inbound receives.
	Dispatcher routing.Dispatcher
}
