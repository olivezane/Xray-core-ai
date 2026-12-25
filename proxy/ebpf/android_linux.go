package ebpf

import (
	goerrors "errors"
	"os"
	"runtime"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
)

// onAndroid is whether this is Android, where a build for Linux runs as well.
var onAndroid = runtime.GOOS == "android" || exists("/system/bin/app_process")

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// androidDefaultRoutes returns those of routes that apps use which do not ask for a network. Android has a table for
// each network, with a default route of its own, and rules that choose one. The others must be left alone: calls and
// text messages go through one of them (IMS).
func androidDefaultRoutes(routes []netlink.Route) ([]netlink.Route, error) {
	rules, err := listRules()
	if err != nil {
		return nil, err
	}
	tables := androidDefaultTables(rules)
	var kept []netlink.Route
	for _, route := range routes {
		if _, found := tables[route.Table]; found {
			kept = append(kept, route)
		}
	}
	return kept, nil
}

func listRules() ([]netlink.Rule, error) {
	for attempt := 0; ; attempt++ {
		rules, err := netlink.RuleList(netlink.FAMILY_ALL)
		// the rules changed while they were listed
		if goerrors.Is(err, netlink.ErrDumpInterrupted) && attempt < 3 {
			continue
		}
		if err != nil && !goerrors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, errors.New("failed to list the ip rules").Base(err)
		}
		return rules, nil
	}
}

// androidDefaultTables returns the tables of the default network, and of a VPN if there is one. Their rules are like
//
//	31000: from all fwmark 0x0/0xffff iif lo lookup wlan0
//	13000: from all fwmark 0x0/0x20000 iif lo uidrange 0-99999 lookup tun0
//
// The mark has the network that an app asked for, 0 if it did not.
func androidDefaultTables(rules []netlink.Rule) map[int]struct{} {
	tables := make(map[int]struct{})
	for _, rule := range rules {
		if rule.Mark == 0 && rule.Mask != nil && *rule.Mask != 0 && rule.IifName == "lo" && rule.OifName == "" && rule.Table > 0 {
			tables[rule.Table] = struct{}{}
		}
	}
	return tables
}
