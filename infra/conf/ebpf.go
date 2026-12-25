package conf

import (
	gonet "net"
	"os/user"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/androidapp"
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
	ForwardInterfaces StringList `json:"forwardInterfaces"`
	// Hotspot takes the traffic of the devices this host shares its network with, on the interfaces these are on.
	Hotspot bool         `json:"hotspot"`
	Network *NetworkList `json:"network"`
	// IncludeIP and ExcludeIP choose the destinations, as the ip field of a routing rule does. What is in both is
	// excluded.
	IncludeIP  StringList  `json:"includeIP"`
	ExcludeIP  *StringList `json:"excludeIP"`
	CaptureDNS bool        `json:"captureDNS"`
	// IncludePort and ExcludePort choose the destination ports in the same way.
	IncludePort *PortList `json:"includePort"`
	ExcludePort *PortList `json:"excludePort"`
	// IncludeUser and ExcludeUser choose the traffic of this host by who runs the app: a name, an ID or a range of IDs.
	IncludeUser StringList `json:"includeUser"`
	ExcludeUser StringList `json:"excludeUser"`
	// IncludePackage and ExcludePackage choose it by the app on Android, in every AndroidUser or, without those, every
	// Android user there is. AndroidUser alone chooses all apps of theirs.
	IncludePackage []string `json:"includePackage"`
	ExcludePackage []string `json:"excludePackage"`
	AndroidUser    []uint32 `json:"androidUser"`
	// IncludeSource and ExcludeSource choose the traffic of other hosts by their IP, as the ip field of a routing rule
	// does, or their MAC address.
	IncludeSource StringList `json:"includeSource"`
	ExcludeSource StringList `json:"excludeSource"`
	UserLevel     uint32     `json:"userLevel"`
}

// Build implements Buildable.
func (v *EBPFConfig) Build() (proto.Message, error) {
	config := &ebpf.Config{
		ForwardInterfaces: v.ForwardInterfaces,
		Hotspot:           v.Hotspot,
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
	forwards := config.Hotspot || len(config.ForwardInterfaces) > 0
	if len(config.LocalInterfaces) == 0 && !forwards {
		return nil, errors.New("localInterfaces, forwardInterfaces or hotspot needs to be set")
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
	config.ExcludedPort = v.excludedPorts()

	if len(config.LocalInterfaces) == 0 && len(v.IncludeUser)+len(v.ExcludeUser)+len(v.IncludePackage)+len(v.ExcludePackage)+len(v.AndroidUser) > 0 {
		return nil, errors.New("users and packages are of the traffic of this host, which needs localInterfaces")
	}
	newRange := func(from, to uint32) *ebpf.UserRange { return &ebpf.UserRange{From: from, To: to} }
	if config.IncludedUser, err = parseUsers(v.IncludeUser, newRange); err != nil {
		return nil, errors.New("invalid includeUser").Base(err)
	}
	if config.ExcludedUser, err = parseUsers(v.ExcludeUser, newRange); err != nil {
		return nil, errors.New("invalid excludeUser").Base(err)
	}
	if err := androidapp.Check(v.IncludePackage, v.ExcludePackage, v.AndroidUser); err != nil {
		return nil, err
	}
	config.IncludedPackage, config.ExcludedPackage, config.AndroidUser = v.IncludePackage, v.ExcludePackage, v.AndroidUser

	if !forwards && len(v.IncludeSource)+len(v.ExcludeSource) > 0 {
		return nil, errors.New("includeSource and excludeSource are of the traffic of other hosts, which needs forwardInterfaces or hotspot")
	}
	if config.IncludedSource, config.ExcludedSource, err = parseSources(v.IncludeSource, v.ExcludeSource); err != nil {
		return nil, err
	}
	return config, nil
}

// excludedPorts returns all that ExcludePort has or IncludePort has not.
func (v *EBPFConfig) excludedPorts() []*net.PortRange {
	var excluded [65536]bool
	if v.IncludePort != nil {
		for i := range excluded {
			excluded[i] = true
		}
	}
	set := func(list *PortList, value bool) {
		if list == nil {
			return
		}
		for _, r := range list.Range {
			for port := r.From; port <= min(r.To, 65535); port++ {
				excluded[port] = value
			}
		}
	}
	set(v.IncludePort, false)
	set(v.ExcludePort, true)
	var ranges []*net.PortRange
	for port, is := range excluded {
		if !is {
			continue
		}
		if port > 0 && excluded[port-1] {
			ranges[len(ranges)-1].To = uint32(port)
			continue
		}
		ranges = append(ranges, &net.PortRange{From: uint32(port), To: uint32(port)})
	}
	return ranges
}

// parseUsers returns what newRange makes of each of the users: a name, an ID or a range of IDs.
func parseUsers[T any](users StringList, newRange func(from, to uint32) T) ([]T, error) {
	var ranges []T
	for _, name := range users {
		name = strings.TrimSpace(name)
		first, last, isRange := strings.Cut(name, "-")
		from, err := strconv.ParseUint(first, 10, 32)
		to := from
		if err == nil && isRange {
			to, err = strconv.ParseUint(last, 10, 32)
		}
		if err != nil {
			// a name may have a "-" too
			account, lookupErr := user.Lookup(name)
			if lookupErr != nil {
				return nil, lookupErr
			}
			if from, err = strconv.ParseUint(account.Uid, 10, 32); err != nil {
				return nil, errors.New("user ", name, " has no numeric ID").Base(err)
			}
			to = from
		}
		if to < from {
			return nil, errors.New("invalid range of users ", name)
		}
		ranges = append(ranges, newRange(uint32(from), uint32(to)))
	}
	return ranges, nil
}

// parseSources tells the MAC addresses from the rules for IPs. What is in both lists is excluded.
func parseSources(include, exclude StringList) (included, excluded []string, err error) {
	parse := func(sources StringList) (*netipx.IPSet, []string, error) {
		var rules, macs []string
		for _, source := range sources {
			if mac, err := gonet.ParseMAC(source); err == nil && len(mac) == 6 {
				macs = append(macs, mac.String())
			} else {
				rules = append(rules, source)
			}
		}
		if len(rules) == 0 {
			return new(netipx.IPSet), macs, nil
		}
		set, err := geodata.IPRulesToSet(rules)
		return set, macs, err
	}
	includedSet, includedMACs, err := parse(include)
	if err != nil {
		return nil, nil, errors.New("invalid includeSource").Base(err)
	}
	excludedSet, excludedMACs, err := parse(exclude)
	if err != nil {
		return nil, nil, errors.New("invalid excludeSource").Base(err)
	}
	var b netipx.IPSetBuilder
	b.AddSet(includedSet)
	b.RemoveSet(excludedSet)
	rest, err := b.IPSet()
	if err != nil {
		return nil, nil, err
	}
	for _, prefix := range rest.Prefixes() {
		included = append(included, prefix.String())
	}
	if included = append(included, includedMACs...); len(include) > 0 && len(included) == 0 {
		return nil, nil, errors.New("excludeSource leaves nothing of includeSource")
	}
	for _, prefix := range excludedSet.Prefixes() {
		excluded = append(excluded, prefix.String())
	}
	return included, append(excluded, excludedMACs...), nil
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
