package masque

import (
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy"
)

// Deps are what a MASQUE inbound or outbound takes from the instance it runs
// in.
type Deps struct {
	// Policy gives an outbound the timeouts and buffer size of a user level.
	Policy proxy.PolicyManager
	// Dispatcher routes the connections an inbound receives.
	Dispatcher routing.Dispatcher
}
