// Package ebpf is an inbound that takes the traffic of this host, and of the hosts it is the gateway of, with eBPF
// programs in place of a TUN or of firewall rules. See README.md.
package ebpf

import (
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy"
)

// AutoInterface in Config.LocalInterfaces stands for the interfaces that have a default route.
const AutoInterface = "auto"

// Deps are what an eBPF inbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the buffer size and timeouts of the inbound's user level.
	Policy proxy.PolicyManager
	// Dispatcher routes the connections that are captured.
	Dispatcher routing.Dispatcher
}
