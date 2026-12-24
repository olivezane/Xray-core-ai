//go:build linux && !android

package tun

import (
	"cmp"
	"context"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// Without a choice of whose traffic goes into the TUN, the routes of autoSystemRoutingTable go into the main table,
// where they are for everyone. With one they go into a table of their own, and ip rules send there what is chosen.
// So they do without one if the main table has a route that would win over one of them, see outranked, but if that
// cannot be done they go into the main table all the same.
// The rules take the priorities from linuxRulePriority on:
//
//	+0  from all iif <tun> goto +5             always
//	    from all <what is excluded> goto +5    for each of autoSystemExclude*
//	+1  from all <what is included> goto +3    for each of autoSystemInclude*
//	+2  from all goto +5                       if there is any of those
//	+3  from all lookup main suppress_prefixlength <shortest of the TUN's routes>
//	+4  from all lookup <table>
//	+5  from all nop                           where the rest goes on with the rules of the system
//
// +3 keeps what the main table has a more specific route for, such as the local network, out of the TUN, as it is when
// the routes are in the main table. What is chosen and has no route in either goes on after +5 like the rest.
//
// The numbers are not those of Android here, which sing-box and mihomo use on Linux as well.
const (
	linuxRouteTable   = 3776
	linuxRulePriority = 9100

	linuxRuleExclude = linuxRulePriority
	linuxRuleInclude = linuxRulePriority + 1
	linuxRuleOthers  = linuxRulePriority + 2
	linuxRuleMain    = linuxRulePriority + 3
	linuxRuleLookup  = linuxRulePriority + 4
	linuxRuleEnd     = linuxRulePriority + 5
)

// selectsTraffic reports whether the configuration chooses whose traffic goes into the TUN.
func selectsTraffic(c *Config) bool {
	return len(c.AutoSystemIncludeUser)+len(c.AutoSystemExcludeUser)+
		len(c.AutoSystemIncludeInterface)+len(c.AutoSystemExcludeInterface)+
		len(c.AutoSystemIncludeSource)+len(c.AutoSystemExcludeSource)+
		len(c.AutoSystemExcludePort)+len(c.AutoSystemExcludeSourcePort) > 0
}

// outranked reports whether the main table has a route to the same destination as one of cidrs that the kernel prefers:
// the lower metric wins, and those of the TUN have 1. A default route that ip, ifupdown or dhclient adds has 0 for IPv4.
// The least that IPv6 has is 1, and of two that have the same the kernel uses the first, or both.
func outranked(cidrs []string, routes []netlink.Route, tunIndex int) bool {
	present := make(map[netip.Prefix]bool)
	for _, route := range routes {
		if route.LinkIndex == tunIndex || route.Priority > 1 {
			continue
		}
		if route.Dst == nil {
			// a default route of older versions of netlink
			address := netip.IPv4Unspecified()
			if route.Family == unix.AF_INET6 {
				address = netip.IPv6Unspecified()
			}
			present[netip.PrefixFrom(address, 0)] = true
			continue
		}
		if address, ok := netip.AddrFromSlice(route.Dst.IP); ok {
			bits, _ := route.Dst.Mask.Size()
			present[netip.PrefixFrom(address.Unmap(), bits)] = true
		}
	}
	for _, cidr := range cidrs {
		if prefix, err := netip.ParsePrefix(cidr); err == nil && present[prefix.Masked()] {
			return true
		}
	}
	return false
}

// outrankedInMain reports whether the main table has a route that would win over one of the TUN's there.
func (t *LinuxTun) outrankedInMain() bool {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "[tun] failed to list the routes of the main table")
		return false
	}
	return outranked(t.options.AutoSystemRoutingTable, routes, t.tunLink.Attrs().Index)
}

// linuxRules returns the ip rules for the choice of c in the order they are added. Until the last of them is there,
// nothing goes into the TUN, so nothing that is excluded does in between.
func linuxRules(tunName string, c *Config) ([]*netlink.Rule, error) {
	// the shortest route of each family. One without routes needs no rules
	shortest := make(map[int]int)
	for _, cidr := range c.AutoSystemRoutingTable {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, errors.New("invalid system route ", cidr).Base(err)
		}
		family := familyOf(prefix)
		if bits, found := shortest[family]; !found || prefix.Bits() < bits {
			shortest[family] = prefix.Bits()
		}
	}

	var rules []*netlink.Rule
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		bits, found := shortest[family]
		if !found {
			continue
		}
		add := func(priority, target int) *netlink.Rule {
			r := netlink.NewRule()
			r.Family, r.Priority, r.Goto = family, priority, target
			rules = append(rules, r)
			return r
		}
		// users are those of the traffic of this host: the kernel takes what it forwards for traffic of user 0
		addUsers := func(users []*UserRange, priority, target int) {
			for _, u := range users {
				r := add(priority, target)
				r.IifName, r.UIDRange = "lo", netlink.NewRuleUIDRange(u.From, u.To)
			}
		}
		addInterfaces := func(names []string, priority, target int) {
			for _, name := range names {
				add(priority, target).IifName = name
			}
		}
		addSources := func(cidrs []string, priority, target int) error {
			for _, cidr := range cidrs {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					return errors.New("invalid source ", cidr).Base(err)
				}
				if familyOf(prefix) != family {
					continue
				}
				if r := add(priority, target); prefix.Bits() > 0 {
					_, r.Src, _ = net.ParseCIDR(prefix.Masked().String())
				}
			}
			return nil
		}
		// ports are those of TCP and UDP: a rule for any protocol would take the type of an ICMP message for one
		addPorts := func(ranges []*xnet.PortRange, set func(*netlink.Rule, *netlink.RulePortRange)) {
			for _, ports := range ranges {
				for _, proto := range []int{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
					r := add(linuxRuleExclude, linuxRuleEnd)
					r.IPProto = proto
					set(r, netlink.NewRulePortRange(uint16(ports.From), uint16(min(ports.To, math.MaxUint16))))
				}
			}
		}

		// the kernel passes over a goto to a priority that has no rule, so the end comes first
		add(linuxRuleEnd, -1).Type = frActNop
		addInterfaces([]string{tunName}, linuxRuleExclude, linuxRuleEnd)
		addInterfaces(c.AutoSystemExcludeInterface, linuxRuleExclude, linuxRuleEnd)
		addUsers(c.AutoSystemExcludeUser, linuxRuleExclude, linuxRuleEnd)
		if err := addSources(c.AutoSystemExcludeSource, linuxRuleExclude, linuxRuleEnd); err != nil {
			return nil, err
		}
		addPorts(c.AutoSystemExcludePort, func(r *netlink.Rule, ports *netlink.RulePortRange) { r.Dport = ports })
		addPorts(c.AutoSystemExcludeSourcePort, func(r *netlink.Rule, ports *netlink.RulePortRange) { r.Sport = ports })

		if len(c.AutoSystemIncludeUser)+len(c.AutoSystemIncludeInterface)+len(c.AutoSystemIncludeSource) > 0 {
			add(linuxRuleOthers, linuxRuleEnd)
			addUsers(c.AutoSystemIncludeUser, linuxRuleInclude, linuxRuleMain)
			addInterfaces(c.AutoSystemIncludeInterface, linuxRuleInclude, linuxRuleMain)
			if err := addSources(c.AutoSystemIncludeSource, linuxRuleInclude, linuxRuleMain); err != nil {
				return nil, err
			}
		}
		r := add(linuxRuleMain, -1)
		r.Table, r.SuppressPrefixlen = unix.RT_TABLE_MAIN, bits
		add(linuxRuleLookup, -1).Table = linuxRouteTable
	}
	return rules, nil
}

func familyOf(prefix netip.Prefix) int {
	if prefix.Addr().Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// ownLinuxRule reports whether r, as a listing of the rules gives it, is one that linuxRules adds, left behind by a
// process that was killed, and not one of somebody else's at a priority of the block.
func ownLinuxRule(r *netlink.Rule) bool {
	if r.Priority < linuxRuleExclude || r.Priority > linuxRuleEnd {
		return false
	}
	switch r.Priority {
	case linuxRuleMain:
		return r.Table == unix.RT_TABLE_MAIN && r.SuppressPrefixlen >= 0
	case linuxRuleLookup:
		return r.Table == linuxRouteTable
	case linuxRuleEnd:
		return r.Goto < 0 && r.Table == 0
	default:
		return r.Goto == linuxRuleMain || r.Goto == linuxRuleEnd
	}
}

// claimRouteTable makes sure that no other TUN uses the table and the rules, and removes the rules that one that was
// killed left behind. Its routes went with its interface.
func (t *LinuxTun) claimRouteTable() error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: linuxRouteTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return errors.New("failed to list the routes of table ", linuxRouteTable).Base(err)
	}
	for _, route := range routes {
		if route.LinkIndex != t.tunLink.Attrs().Index {
			return errors.New("routing table ", linuxRouteTable, " is in use by another TUN: only one can choose whose traffic it takes, or take that of a route with metric 0")
		}
	}
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return errors.New("failed to list the ip rules").Base(err)
	}
	var stale []*netlink.Rule
	for i := range rules {
		if ownLinuxRule(&rules[i]) {
			stale = append(stale, &rules[i])
		}
	}
	if len(stale) == 0 {
		return nil
	}
	errors.LogInfo(context.Background(), "[tun] removing ", len(stale), " ip rules that a TUN left behind")
	return deleteLinuxRules(stale)
}

// deleteLinuxRules removes rules, those that send traffic into the TUN first. The kernel removes the first rule of a
// priority that has the conditions it is given, whatever others that has, so those with more go before those with less.
func deleteLinuxRules(rules []*netlink.Rule) error {
	conditions := func(r *netlink.Rule) (n int) {
		for _, set := range []bool{r.IifName != "", r.Src != nil, r.Sport != nil, r.Dport != nil, r.UIDRange != nil} {
			if set {
				n++
			}
		}
		return n
	}
	rules = slices.Clone(rules)
	slices.SortStableFunc(rules, func(a, b *netlink.Rule) int {
		return cmp.Or(cmp.Compare(b.Priority, a.Priority), cmp.Compare(conditions(b), conditions(a)))
	})
	var errs []error
	for _, r := range rules {
		if err := netlink.RuleDel(r); err != nil {
			errs = append(errs, errors.New("failed to delete the ip rule ", ruleKey(r)).Base(err))
		}
	}
	return errors.Combine(errs...)
}

// setSystemRules adds the rules that send what is chosen to the table of the TUN's routes, or none of them.
func (t *LinuxTun) setSystemRules() error {
	rules, err := linuxRules(t.ifaceName(), t.options)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if err := netlink.RuleAdd(r); err != nil {
			if errors.Cause(err) == unix.EEXIST {
				// something is listed twice
				continue
			}
			_ = t.unsetSystemRules()
			return errors.New("failed to add the ip rule ", ruleKey(r)).Base(err)
		}
		t.systemRules = append(t.systemRules, r)
	}
	if err := t.checkSystemRules(); err != nil {
		_ = t.unsetSystemRules()
		return err
	}
	t.loosenReversePath()
	errors.LogInfo(context.Background(), "[tun] ", len(t.systemRules), " ip rules send traffic to the routes of the TUN in table ", linuxRouteTable)
	return nil
}

// checkSystemRules makes sure that the rules are there as they were meant. A kernel that does not know a condition
// leaves it out without a word, and the rule is one for all traffic then.
func (t *LinuxTun) checkSystemRules() error {
	listed, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return errors.New("failed to list the ip rules").Base(err)
	}
	present := make(map[string]bool, len(listed))
	for i := range listed {
		present[ruleKey(&listed[i])] = true
	}
	for _, r := range t.systemRules {
		if !present[ruleKey(r)] {
			return errors.New("the kernel did not take the ip rule ", ruleKey(r), " as it is: users need Linux 4.10, ports 4.17")
		}
	}
	return nil
}

func (t *LinuxTun) unsetSystemRules() error {
	err := deleteLinuxRules(t.systemRules)
	t.systemRules = nil
	return err
}

// loosenReversePath keeps a strict rp_filter from dropping what comes out of the TUN: it looks for the way back as
// user 0 of this host, which may not be who was chosen, and finds another interface. The larger of the value for all
// interfaces and that of the TUN counts, so the loose one of the TUN, 2, overrides the strict one for all, 1.
func (t *LinuxTun) loosenReversePath() {
	const dir = "/proc/sys/net/ipv4/conf/"
	own, strict := dir+t.ifaceName()+"/rp_filter", false
	for _, path := range []string{dir + "all/rp_filter", own} {
		value, err := os.ReadFile(path)
		if err != nil {
			return
		}
		switch strings.TrimSpace(string(value)) {
		case "1":
			strict = true
		case "2":
			return
		}
	}
	if !strict {
		return
	}
	if err := os.WriteFile(own, []byte("2"), 0o644); err != nil {
		errors.LogWarningInner(context.Background(), err, "[tun] failed to set rp_filter of ", t.ifaceName(), " to 2, the kernel may drop what comes out of the TUN")
	}
}
