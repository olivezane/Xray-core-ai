//go:build linux && !android

package tun

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The rules in the order they are added: what would let excluded traffic into the TUN comes last.
func TestLinuxRules(t *testing.T) {
	rules, err := linuxRules("xray0", &Config{
		AutoSystemRoutingTable:      []string{"10.0.0.0/8", "8.0.0.0/6"},
		AutoSystemIncludeUser:       []*UserRange{{From: 1000, To: 1999}},
		AutoSystemIncludeInterface:  []string{"br-lan"},
		AutoSystemIncludeSource:     []string{"0.0.0.0/0", "fd00::/8"},
		AutoSystemExcludeSource:     []string{"192.168.1.2/32"},
		AutoSystemExcludeSourcePort: ports(22, 70000),
	})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, r := range rules {
		keys = append(keys, ruleKey(r))
	}
	want := []string{
		"2 9105 nop",
		"2 9100 iif xray0 goto 9105",
		"2 9100 from 192.168.1.2/32 goto 9105",
		"2 9100 sport 22-65535 goto 9105",
		"2 9100 sport 22-65535 goto 9105",
		"2 9102 goto 9105",
		"2 9101 iif lo uid 1000-1999 goto 9103",
		"2 9101 iif br-lan goto 9103",
		"2 9101 goto 9103",
		"2 9103 table 254 suppress 6",
		"2 9104 table 3776",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("rules:\n%s\nwant:\n%s", strings.Join(keys, "\n"), strings.Join(want, "\n"))
	}
	if rules[3].IPProto != unix.IPPROTO_TCP || rules[4].IPProto != unix.IPPROTO_UDP {
		t.Error("ports of protocols ", rules[3].IPProto, " and ", rules[4].IPProto)
	}

	for _, config := range []*Config{
		{AutoSystemRoutingTable: []string{"nothing"}},
		{AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoSystemExcludeSource: []string{"nothing"}},
		{AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoSystemIncludeSource: []string{"nothing"}},
	} {
		if _, err := linuxRules("xray0", config); err == nil {
			t.Error("accepted ", config)
		}
	}
}

func TestOutranked(t *testing.T) {
	route := func(cidr string, metric, index int) netlink.Route {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return netlink.Route{Dst: dst, Priority: metric, LinkIndex: index}
	}
	const own = 7
	for _, test := range []struct {
		route netlink.Route
		want  bool
	}{
		{route("0.0.0.0/0", 0, 2), true},
		{netlink.Route{Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, LinkIndex: 2}, true},
		{netlink.Route{Family: unix.AF_INET, LinkIndex: 2}, true},
		{netlink.Route{Family: unix.AF_INET6, LinkIndex: 2, Priority: 1024}, false},
		{route("0.0.0.0/0", 1, 2), true},
		{route("0.0.0.0/0", 100, 2), false},
		{route("0.0.0.0/0", 0, own), false},
		{route("0.0.0.0/1", 0, 2), false},
		{route("::/0", 1, 2), false},
		{route("10.0.0.0/8", 0, 2), true},
	} {
		if got := outranked([]string{"0.0.0.0/0", "10.1.0.0/8"}, []netlink.Route{test.route}, own); got != test.want {
			t.Errorf("%v with metric %d: outranked = %v, want %v", test.route.Dst, test.route.Priority, got, test.want)
		}
	}
}
