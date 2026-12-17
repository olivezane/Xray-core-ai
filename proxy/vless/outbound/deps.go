package outbound

import (
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy"
)

// Deps are what a VLESS outbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the timeouts and buffer size of a user level.
	Policy proxy.PolicyManager
	// Dispatcher routes the traffic a reverse proxy brings in. Only an
	// outbound whose user has reverse settings needs it.
	Dispatcher routing.Dispatcher
}
