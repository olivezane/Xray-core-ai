package tun

import (
	"bufio"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
)

// When Xray creates the TUN itself on Android, as root, the routes of autoSystemRoutingTable go into a table of their
// own, and ip rules send traffic there. The apps that are sent there can be chosen, by the users that apps run as:
// Android gives every app an app ID, and runs it as the user ID userID*100000+appID in every Android user it is
// installed for. The rules take three priorities from androidRulePriority on:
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

	// androidUserRange is how many user IDs an Android user has, see UserHandle.PER_USER_RANGE
	androidUserRange = 100000

	androidPackagesList = "/data/system/packages.list"
	androidUsersDir     = "/data/user"

	// the action of an ip rule that does nothing (FR_ACT_NOP of linux/fib_rules.h)
	frActNop = 3
)

// uidRange is the user IDs from from to to, both included.
type uidRange struct {
	from, to uint32
}

// androidSelection is the user IDs the rules choose: those of include, or every one with all set, less those of exclude.
type androidSelection struct {
	all     bool
	include []uidRange
	exclude []uidRange
}

// selectsApps reports whether the configuration chooses apps or users at all.
func selectsApps(c *Config) bool {
	return len(c.AutoSystemIncludePackage) > 0 || len(c.AutoSystemExcludePackage) > 0 || len(c.AutoSystemAndroidUser) > 0
}

// parsePackagesList reads the app IDs of the packages from packages.list, whose lines start with the name of a
// package and the user ID it has for the first Android user, which is its app ID.
func parsePackagesList(r io.Reader) (map[string]uint32, error) {
	apps := make(map[string]uint32)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		apps[fields[0]] = uint32(uid) % androidUserRange
	}
	return apps, scanner.Err()
}

// androidUsers returns the Android users there are, as the directories of their data are named.
func androidUsers(dir string) []uint32 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []uint32{0}
	}
	var users []uint32
	for _, e := range entries {
		if id, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && id <= (1<<32-1)/androidUserRange-1 {
			users = append(users, uint32(id))
		}
	}
	if len(users) == 0 {
		users = []uint32{0}
	}
	slices.Sort(users)
	return users
}

// buildAndroidSelection works out the user IDs the configuration chooses, from the app IDs of the packages and the
// Android users there are. It also returns the packages that are not installed, which choose nothing until they are.
func buildAndroidSelection(c *Config, apps map[string]uint32, installedUsers []uint32) (androidSelection, []string) {
	users := installedUsers
	if len(c.AutoSystemAndroidUser) > 0 {
		users = c.AutoSystemAndroidUser
	}
	var missing []string
	uidsOf := func(packages []string) []uidRange {
		var ranges []uidRange
		for _, name := range packages {
			appID, ok := apps[name]
			if !ok {
				missing = append(missing, name)
				continue
			}
			for _, user := range users {
				uid := user*androidUserRange + appID
				ranges = append(ranges, uidRange{uid, uid})
			}
		}
		return mergeUIDRanges(ranges)
	}

	var s androidSelection
	switch {
	case len(c.AutoSystemIncludePackage) > 0:
		s.include = uidsOf(c.AutoSystemIncludePackage)
	case len(c.AutoSystemAndroidUser) > 0:
		for _, user := range c.AutoSystemAndroidUser {
			s.include = append(s.include, uidRange{user * androidUserRange, user*androidUserRange + androidUserRange - 1})
		}
		s.include = mergeUIDRanges(s.include)
	default:
		s.all = true
	}
	s.exclude = uidsOf(c.AutoSystemExcludePackage)
	return s, missing
}

// mergeUIDRanges sorts ranges and joins those that overlap or touch.
func mergeUIDRanges(ranges []uidRange) []uidRange {
	if len(ranges) == 0 {
		return nil
	}
	slices.SortFunc(ranges, func(a, b uidRange) int {
		switch {
		case a.from < b.from:
			return -1
		case a.from > b.from:
			return 1
		}
		return 0
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.from <= last.to || r.from == last.to+1 {
			last.to = max(last.to, r.to)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// androidRules returns the ip rules that send what s chooses to the table, for each family, in the order they are
// added: the nop that the others go to first, as the kernel ignores a goto to a priority that has no rule.
func androidRules(tunName string, families []int, s androidSelection) []*netlink.Rule {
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
		for _, u := range s.exclude {
			r := newRule(exclude)
			r.UIDRange = netlink.NewRuleUIDRange(u.from, u.to)
			r.Goto = end
			rules = append(rules, r)
		}

		if s.all {
			r := newRule(lookup)
			r.Table = androidRouteTable
			rules = append(rules, r)
			continue
		}
		for _, u := range s.include {
			r := newRule(lookup)
			r.UIDRange = netlink.NewRuleUIDRange(u.from, u.to)
			r.Table = androidRouteTable
			rules = append(rules, r)
		}
	}
	return rules
}

// ruleKey tells rules of androidRules apart, so that an update only adds and removes those that change.
func ruleKey(r *netlink.Rule) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(r.Family))
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(r.Priority))
	if r.IifName != "" {
		b.WriteString(" iif " + r.IifName)
	}
	if r.UIDRange != nil {
		b.WriteString(" uid " + strconv.FormatUint(uint64(r.UIDRange.Start), 10) + "-" + strconv.FormatUint(uint64(r.UIDRange.End), 10))
	}
	switch {
	case r.Goto >= 0:
		b.WriteString(" goto " + strconv.Itoa(r.Goto))
	case r.Type == frActNop:
		b.WriteString(" nop")
	default:
		b.WriteString(" table " + strconv.Itoa(r.Table))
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

// CheckAndroidApps refuses a name that cannot be the one of a package, so that a typo is not taken for an app that
// is not installed, and an Android user whose user IDs would not fit in 32 bits.
func CheckAndroidApps(include, exclude []string, users []uint32) error {
	for _, user := range users {
		if user > (1<<32-1)/androidUserRange-1 {
			return errors.New("invalid Android user ", user)
		}
	}
	for _, name := range slices.Concat(include, exclude) {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool {
			return !(r == '.' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		}) {
			return errors.New("invalid package name ", strconv.Quote(name))
		}
	}
	return nil
}
