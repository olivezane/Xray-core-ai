package conf

import (
	"slices"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/ebpf"
	"go4.org/netipx"
	"google.golang.org/protobuf/proto"
)

// ebpfDefaultExcludeIP is what EBPFConfig.ExcludeIP is if it is not set: the networks that are not the internet. The
// pools of FakeDNS, 198.18.0.0/15 and fc00::/18, are not among them.
var ebpfDefaultExcludeIP = StringList{
	"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8",
}

type EBPFConfig struct {
	// LocalInterfaces are the interfaces whose outgoing traffic of this host is taken, "auto" for those with a
	// default route. That is the default if ForwardInterfaces is not set either.
	LocalInterfaces *StringList `json:"localInterfaces"`
	// ForwardInterfaces are the interfaces whose incoming traffic to elsewhere is taken.
	ForwardInterfaces StringList   `json:"forwardInterfaces"`
	Network           *NetworkList `json:"network"`
	// IncludeIP and ExcludeIP choose the destinations, as the ip field of a routing rule does. What is in both is
	// excluded.
	IncludeIP  StringList  `json:"includeIP"`
	ExcludeIP  *StringList `json:"excludeIP"`
	CaptureDNS bool        `json:"captureDNS"`
	UserLevel  uint32      `json:"userLevel"`
}

// Build implements Buildable.
func (v *EBPFConfig) Build() (proto.Message, error) {
	config := &ebpf.Config{
		ForwardInterfaces: v.ForwardInterfaces,
		Networks:          []net.Network{net.Network_TCP, net.Network_UDP},
		CaptureDns:        v.CaptureDNS,
		UserLevel:         v.UserLevel,
	}
	switch {
	case v.LocalInterfaces != nil:
		config.LocalInterfaces = *v.LocalInterfaces
	case len(v.ForwardInterfaces) == 0:
		config.LocalInterfaces = []string{ebpf.AutoInterface}
	}
	if len(config.LocalInterfaces) == 0 && len(config.ForwardInterfaces) == 0 {
		return nil, errors.New("localInterfaces or forwardInterfaces needs to be set")
	}
	if slices.Contains(config.LocalInterfaces, "") || slices.Contains(config.ForwardInterfaces, "") {
		return nil, errors.New("localInterfaces and forwardInterfaces take no empty names")
	}
	if slices.Contains(config.ForwardInterfaces, ebpf.AutoInterface) {
		return nil, errors.New(`forwardInterfaces does not take "auto"`)
	}
	if v.Network != nil {
		config.Networks = v.Network.Build()
		for _, network := range config.Networks {
			if network != net.Network_TCP && network != net.Network_UDP {
				return nil, errors.New("network needs to be tcp, udp or both")
			}
		}
		if len(config.Networks) == 0 {
			return nil, errors.New("network needs to be tcp, udp or both")
		}
	}
	excluded, err := v.excludedIP()
	if err != nil {
		return nil, err
	}
	config.ExcludedIp = excluded
	return config, nil
}

// excludedIP returns all that ExcludeIP has or IncludeIP has not.
func (v *EBPFConfig) excludedIP() ([]string, error) {
	var b netipx.IPSetBuilder
	if len(v.IncludeIP) > 0 {
		included, err := geodata.IPRulesToSet(v.IncludeIP)
		if err != nil {
			return nil, errors.New("invalid includeIP").Base(err)
		}
		b.AddSet(included)
		b.Complement()
	}
	exclude := ebpfDefaultExcludeIP
	if v.ExcludeIP != nil {
		exclude = *v.ExcludeIP
	}
	if len(exclude) > 0 {
		excluded, err := geodata.IPRulesToSet(exclude)
		if err != nil {
			return nil, errors.New("invalid excludeIP").Base(err)
		}
		b.AddSet(excluded)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, errors.New("invalid includeIP or excludeIP").Base(err)
	}
	prefixes := set.Prefixes()
	cidrs := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		cidrs[i] = prefix.String()
	}
	return cidrs, nil
}
