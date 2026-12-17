package outbound

import "github.com/xtls/xray-core/proxy"

// Deps are what a VMess outbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the timeouts and buffer size of a user level.
	Policy proxy.PolicyManager
}
