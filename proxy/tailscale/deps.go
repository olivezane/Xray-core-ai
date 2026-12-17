package tailscale

import "github.com/xtls/xray-core/proxy"

// Deps are what a Tailscale outbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the timeouts and buffer size of the outbound's user level.
	Policy proxy.PolicyManager
}
