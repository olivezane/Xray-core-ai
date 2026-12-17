package shadowsocks_2022

import "github.com/xtls/xray-core/proxy"

// Deps are what a Shadowsocks 2022 inbound or outbound takes from the instance it runs in.
type Deps struct {
	// Policy gives the timeouts and buffer size of a user level.
	Policy proxy.PolicyManager
}
