// Code that is not generated: the settings of this package are plain Go values,
// and they say the name a configuration written for the API calls them.

package tailscale

// Config is the settings of a tailscale outbound: a Tailscale node that runs
// inside the process, on its own user-space network stack, and carries the
// connections routed to the outbound over the tailnet.
type Config struct {
	// Hostname is the name the node presents to the control server.
	Hostname string `json:"hostname,omitempty"`
	// AuthKey registers the node the first time it starts. Once the node is
	// registered its identity is kept in StateDir, and the key is not used.
	AuthKey string `json:"authKey,omitempty"`
	// ControlURL is the coordination server, such as a Headscale instance. Empty
	// means the Tailscale default.
	ControlURL string `json:"controlUrl,omitempty"`
	// StateDir is where the node keeps its identity and state. Each tailscale
	// outbound needs a directory of its own.
	StateDir string `json:"stateDir,omitempty"`
	// Ephemeral registers the node as an ephemeral one, removed from the tailnet
	// soon after it goes offline.
	Ephemeral bool `json:"ephemeral,omitempty"`
	// ExitNode is the IP or the MagicDNS base name of the peer that carries the
	// connections to destinations outside the tailnet. Empty means no exit node.
	ExitNode string `json:"exitNode,omitempty"`
	// ExitNodeAllowLANAccess lets connections to the local network bypass the
	// exit node.
	ExitNodeAllowLANAccess bool `json:"exitNodeAllowLanAccess,omitempty"`
	// AcceptRoutes accepts the subnet routes the peers advertise.
	AcceptRoutes bool `json:"acceptRoutes,omitempty"`
	// AdvertiseTags are the ACL tags the node asks the control server for.
	AdvertiseTags []string `json:"advertiseTags,omitempty"`
	// Port is the UDP port of the node for WireGuard and peer-to-peer traffic;
	// zero picks one.
	Port uint32 `json:"port,omitempty"`
}

// SettingsName is what a configuration written for the API calls these settings.
func (*Config) SettingsName() string {
	return "xray.proxy.tailscale.Config"
}
