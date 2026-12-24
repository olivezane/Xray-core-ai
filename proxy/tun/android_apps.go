package tun

import (
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/androidapp"
)

// When Xray creates the TUN itself on Android, as root, the routes of autoSystemRoutingTable go into a table of their
// own, and ip rules send traffic there. The apps that are sent there can be chosen, by the users that apps run as:
// see package androidapp. The rules take three priorities from androidRulePriority on:
//
//	+0  from all iif <tun> goto +2        always
//	    from all uidrange <app> goto +2   for each app of autoSystemExcludePackage
//	+1  from all uidrange <app> lookup <table>   for each app of autoSystemIncludePackage,
//	                                             or each user of autoSystemAndroidUser,
//	                                             or once, for every traffic, without both
//	+2  from all nop                      where what is excluded goes on with the rules of the system
//
// The traffic that comes out of the TUN is always excluded: what Xray sends to the devices of a hotspot would go back
// into the TUN through the table's routes otherwise. The kernel looks forwarded traffic up as the one of user ID 0,
// so a hotspot's traffic goes into the TUN unless the apps or users chosen leave user ID 0 out.

const (
	androidRouteTable   = 2022
	androidRulePriority = 9000
	androidRuleSpan     = 3

	// the action of an ip rule that does nothing (FR_ACT_NOP of linux/fib_rules.h)
	frActNop = 3
)

// selectsApps reports whether the configuration chooses apps or users at all.
func selectsApps(c *Config) bool {
	return len(c.AutoSystemIncludePackage) > 0 || len(c.AutoSystemExcludePackage) > 0 || len(c.AutoSystemAndroidUser) > 0
}

// androidRules returns the ip rules that send what s chooses to the table, for each family, in the order they are
// added: the nop that the others go to first, as the kernel ignores a goto to a priority that has no rule.
func androidRules(tunName string, families []int, s androidapp.Selection) []*netlink.Rule {
	exclude := androidRulePriority
	lookup := exclude + 1
	end := exclude + 2

	var rules []*netlink.Rule
	for _, family := range families {
		newRule := func(priority int) *netlink.Rule {
			r := netlink.NewRule()
			r.Family = family
			r.Priority = priority
			return r
		}

		nop := newRule(end)
		nop.Type = frActNop
		rules = append(rules, nop)

		r := newRule(exclude)
		r.IifName = tunName
		r.Goto = end
		rules = append(rules, r)
		for _, u := range s.Exclude {
			r := newRule(exclude)
			r.UIDRange = netlink.NewRuleUIDRange(u.From, u.To)
			r.Goto = end
			rules = append(rules, r)
		}

		if s.All {
			r := newRule(lookup)
			r.Table = androidRouteTable
			rules = append(rules, r)
			continue
		}
		for _, u := range s.Include {
			r := newRule(lookup)
			r.UIDRange = netlink.NewRuleUIDRange(u.From, u.To)
			r.Table = androidRouteTable
			rules = append(rules, r)
		}
	}
	return rules
}

// ruleKey tells rules of androidRules, and of linuxRules, apart, so that an update only adds and removes those that
// change. A rule that was added and the one that a listing gives for it have the same.
func ruleKey(r *netlink.Rule) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(r.Family))
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(r.Priority))
	if r.IifName != "" {
		b.WriteString(" iif " + r.IifName)
	}
	if r.Src != nil {
		b.WriteString(" from " + r.Src.String())
	}
	if r.Sport != nil {
		b.WriteString(" sport " + strconv.Itoa(int(r.Sport.Start)) + "-" + strconv.Itoa(int(r.Sport.End)))
	}
	if r.Dport != nil {
		b.WriteString(" dport " + strconv.Itoa(int(r.Dport.Start)) + "-" + strconv.Itoa(int(r.Dport.End)))
	}
	if r.UIDRange != nil {
		b.WriteString(" uid " + strconv.FormatUint(uint64(r.UIDRange.Start), 10) + "-" + strconv.FormatUint(uint64(r.UIDRange.End), 10))
	}
	switch {
	case r.Goto >= 0:
		b.WriteString(" goto " + strconv.Itoa(r.Goto))
	case r.Type == frActNop || r.Table == 0:
		// a listing does not give the type
		b.WriteString(" nop")
	default:
		b.WriteString(" table " + strconv.Itoa(r.Table))
		if r.SuppressPrefixlen >= 0 {
			b.WriteString(" suppress " + strconv.Itoa(r.SuppressPrefixlen))
		}
	}
	return b.String()
}

// ownAndroidRule reports whether r, as a listing of the rules gives it, is one androidRules adds, left behind by a
// process that ended without removing them, or the single rule of earlier versions at the first priority: one in the
// block of priorities that goes to the table, or to the end of the block, or is the end.
func ownAndroidRule(r *netlink.Rule) bool {
	first := androidRulePriority
	if r.Priority < first || r.Priority >= first+androidRuleSpan {
		return false
	}
	switch {
	case r.Table == androidRouteTable:
		return true
	case r.Goto >= first && r.Goto < first+androidRuleSpan:
		return true
	case r.Priority == first+androidRuleSpan-1 && r.Goto < 0 && r.Table == 0:
		return true // the nop at the end
	}
	return false
}
