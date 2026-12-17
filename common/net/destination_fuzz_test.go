package net_test

import (
	"testing"

	. "github.com/xtls/xray-core/common/net"
)

// FuzzParseDestination parses destination strings as they come from configs
// and from the API. Parsing must never panic, and a TCP or UDP destination
// with an IP address must print to a string that parses back the same.
func FuzzParseDestination(f *testing.F) {
	for _, seed := range []string{
		"tcp:127.0.0.1:80",
		"udp:[2001:db8::1]:53",
		"tcp:example.com:443",
		"unix:/tmp/xray.sock",
		"1.2.3.4:0",
		"[::ffff:1.2.3.4]:8080",
		"tcp::80",
		"tcp:1.2.3.4:65536",
		"udp:[::1",
		" 10.0.0.1 :1",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDestination(s)
		if err != nil || (d.Network != Network_TCP && d.Network != Network_UDP) || !d.Address.Family().IsIP() {
			return
		}
		d2, err := ParseDestination(d.String())
		if err != nil {
			t.Fatalf("%q parsed as %v, which does not parse: %v", s, d, err)
		}
		if d2.Network != d.Network || d2.Port != d.Port || !d2.Address.IP().Equal(d.Address.IP()) {
			t.Fatalf("%q parsed as %v, which parses as %v", s, d, d2)
		}
	})
}

// FuzzParseAddress checks that an IP address prints to a string that parses
// back to the same address.
func FuzzParseAddress(f *testing.F) {
	for _, seed := range []string{"127.0.0.1", "[::1]", "::ffff:10.0.0.1", "example.com", " 8.8.8.8 ", "[]", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		addr := ParseAddress(s)
		if !addr.Family().IsIP() {
			return
		}
		if again := ParseAddress(addr.String()); !again.Family().IsIP() || !again.IP().Equal(addr.IP()) {
			t.Fatalf("%q parsed as %v, which parses as %v", s, addr, again)
		}
	})
}
