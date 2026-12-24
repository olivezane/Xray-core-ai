package tun

import (
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/androidapp"
)

func TestAndroidRules(t *testing.T) {
	// what the rules were before apps could be chosen, with the tun excluded
	if got, want := keys(androidRules("tun0", []int{2}, androidapp.Selection{All: true})), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
		"2 9001 table 2022",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("all: got %q, want %q", got, want)
	}

	s := androidapp.Selection{Include: []androidapp.UIDRange{{From: 10120, To: 10120}, {From: 1000000, To: 1099999}}, Exclude: []androidapp.UIDRange{{From: 10233, To: 10233}}}
	if got, want := keys(androidRules("tun0", []int{2, 10}, s)), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
		"2 9000 uid 10233-10233 goto 9002",
		"2 9001 uid 10120-10120 table 2022",
		"2 9001 uid 1000000-1099999 table 2022",
		"10 9002 nop",
		"10 9000 iif tun0 goto 9002",
		"10 9000 uid 10233-10233 goto 9002",
		"10 9001 uid 10120-10120 table 2022",
		"10 9001 uid 1000000-1099999 table 2022",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("chosen: got %q, want %q", got, want)
	}

	// nothing installed of what is included: no traffic is sent to the table
	if got, want := keys(androidRules("tun0", []int{2}, androidapp.Selection{})), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("nothing: got %q, want %q", got, want)
	}
}

// TestOwnAndroidRule checks that every rule the TUN adds, and the single rule of earlier versions, is found again
// as its own as a listing gives it, and that the rules of others are not.
func TestOwnAndroidRule(t *testing.T) {
	s := androidapp.Selection{Include: []androidapp.UIDRange{{From: 1, To: 2}}, Exclude: []androidapp.UIDRange{{From: 3, To: 3}}}
	for _, r := range androidRules("tun0", []int{2, 10}, s) {
		listed := *r
		listed.Type = 0 // not reported back by a listing
		if !ownAndroidRule(&listed) {
			t.Errorf("%s not found as the TUN's own", ruleKey(r))
		}
	}
	old := netlink.NewRule()
	old.Priority, old.Table = 9000, 2022
	if !ownAndroidRule(old) {
		t.Error("the rule of earlier versions not found as the TUN's own")
	}

	for _, change := range []func(*netlink.Rule){
		func(r *netlink.Rule) { r.Priority, r.Table = 9001, 100 },   // another table in the block
		func(r *netlink.Rule) { r.Priority, r.Table = 8999, 2022 },  // the table before the block
		func(r *netlink.Rule) { r.Priority, r.Table = 9003, 2022 },  // and after it
		func(r *netlink.Rule) { r.Priority, r.Goto = 9000, 10000 },  // a goto elsewhere
		func(r *netlink.Rule) { r.Priority, r.Table = 9001, 0 },     // nothing, but not at the end
		func(r *netlink.Rule) { r.Priority, r.Table = 10000, 2022 }, // netd's priorities
	} {
		r := netlink.NewRule()
		change(r)
		if ownAndroidRule(r) {
			t.Errorf("%s found as the TUN's own", ruleKey(r))
		}
	}
}

func keys(rules []*netlink.Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = ruleKey(r)
	}
	return out
}
