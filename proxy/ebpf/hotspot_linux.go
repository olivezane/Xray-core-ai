package ebpf

import (
	goerrors "errors"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// androidTetherDNS is the user ID of the DNS server that Android runs for the devices of a hotspot (AID_DNS_TETHER).
const androidTetherDNS = 1052

// androidNetworkTables is where the tables of networks begin on Android, which have the index of their interface added.
const androidNetworkTables = 1000

// androidLocalTable is the table of the interfaces that Android has devices of its own network on (local_network).
const androidLocalTable = 97

// listAccessPoints is replaced by tests.
var listAccessPoints = accessPoints

// forwards reports whether the traffic of other hosts is taken.
func (c *Config) forwards() bool {
	return c.Hotspot || len(c.ForwardInterfaces) > 0
}

// hotspotInterfaces returns which of links other devices are connected to, to share the network of this host. was tells
// those that were among them the last time.
func hotspotInterfaces(links []netlink.Link, was func(index int) bool) (map[int]struct{}, error) {
	interfaces := make(map[int]struct{})
	if onAndroid {
		rules, err := listRules()
		if err != nil {
			return nil, err
		}
		tethered, local := androidTetheredInterfaces(rules)
		for _, l := range links {
			attrs := l.Attrs()
			_, found := tethered[attrs.Name]
			if !found && was(attrs.Index) {
				// Another network is about to be shared, or there is none for now. The devices would get past the inbound
				// until the new rule is seen.
				_, found = local[attrs.Name]
			}
			if found {
				interfaces[attrs.Index] = struct{}{}
			}
		}
		return interfaces, nil
	}

	points, err := listAccessPoints()
	if err != nil {
		return nil, err
	}
	bridges := make(map[int]struct{})
	for _, l := range links {
		if l.Type() == "bridge" {
			bridges[l.Attrs().Index] = struct{}{}
		}
	}
	for _, l := range links {
		attrs := l.Attrs()
		if _, found := points[attrs.Index]; !found {
			continue
		}
		index := attrs.Index
		// the packets come in from the bridge then
		if _, bridged := bridges[attrs.MasterIndex]; bridged {
			index = attrs.MasterIndex
		}
		interfaces[index] = struct{}{}
	}
	return interfaces, nil
}

// androidTetheredInterfaces returns the interfaces that Android shares its network with, by Wi-Fi, USB, Bluetooth or
// Ethernet. It adds a rule for each, to the table of the network that is shared:
//
//	21000: from all iif wlan2 lookup rmnet_data0
//
// The rule for what comes out of a VPN is alike, but leads to a table with a small number:
//
//	12000: from all iif tun0 lookup local_network
//
// local has those that devices are on, whether a network is shared with them or not:
//
//	14000: from all iif lo oif wlan2 lookup local_network
func androidTetheredInterfaces(rules []netlink.Rule) (tethered, local map[string]struct{}) {
	tethered, local = make(map[string]struct{}), make(map[string]struct{})
	for _, rule := range rules {
		if rule.OifName != "" && rule.Table == androidLocalTable {
			local[rule.OifName] = struct{}{}
		}
		if rule.IifName != "" && rule.IifName != "lo" && rule.OifName == "" && rule.Mark == 0 && rule.Src == nil && rule.Dst == nil &&
			rule.Table >= androidNetworkTables {
			tethered[rule.IifName] = struct{}{}
		}
	}
	return tethered, local
}

// accessPoints returns the indexes of the Wi-Fi interfaces that are an access point.
func accessPoints() (map[int]struct{}, error) {
	family, err := netlink.GenlFamilyGet(unix.NL80211_GENL_NAME)
	if err != nil {
		if goerrors.Is(err, unix.ENOENT) {
			return nil, nil // there is no Wi-Fi
		}
		return nil, errors.New("failed to look for Wi-Fi").Base(err)
	}
	request := nl.NewNetlinkRequest(int(family.ID), unix.NLM_F_DUMP)
	request.AddData(&nl.Genlmsg{Command: unix.NL80211_CMD_GET_INTERFACE})
	messages, err := request.Execute(unix.NETLINK_GENERIC, 0)
	if err != nil && !goerrors.Is(err, netlink.ErrDumpInterrupted) {
		return nil, errors.New("failed to list the Wi-Fi interfaces").Base(err)
	}
	points := make(map[int]struct{})
	for _, message := range messages {
		if len(message) < nl.SizeofGenlmsg {
			continue
		}
		attributes, err := nl.ParseRouteAttr(message[nl.SizeofGenlmsg:])
		if err != nil {
			return nil, errors.New("failed to parse a Wi-Fi interface").Base(err)
		}
		if index, found := accessPoint(attributes); found {
			points[index] = struct{}{}
		}
	}
	return points, nil
}

func accessPoint(attributes []syscall.NetlinkRouteAttr) (index int, found bool) {
	var kind uint32
	for _, a := range attributes {
		if len(a.Value) < 4 {
			continue
		}
		switch a.Attr.Type {
		case unix.NL80211_ATTR_IFINDEX:
			index = int(nl.NativeEndian().Uint32(a.Value))
		case unix.NL80211_ATTR_IFTYPE:
			kind = nl.NativeEndian().Uint32(a.Value)
		}
	}
	return index, index != 0 && (kind == unix.NL80211_IFTYPE_AP || kind == unix.NL80211_IFTYPE_P2P_GO)
}
