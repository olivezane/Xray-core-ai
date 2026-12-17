package geodata

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
)

func prefixStrings(t *testing.T, rules ...string) []string {
	t.Helper()
	set, err := IPRulesToSet(rules)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range set.Prefixes() {
		out = append(out, p.String())
	}
	return out
}

func TestIPRulesToSetCIDRs(t *testing.T) {
	got := prefixStrings(t, "10.0.0.1/8", "10.1.0.0/16", "fd00::/8", "1.1.1.1")
	want := []string{"1.1.1.1/32", "10.0.0.0/8", "fd00::/8"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestIPRulesToSetReverse(t *testing.T) {
	set, err := IPRulesToSet([]string{"!128.0.0.0/1"})
	if err != nil {
		t.Fatal(err)
	}
	// every address outside the CIDR, of both versions, as the routing field matches them
	for addr, want := range map[string]bool{
		"1.1.1.1":     true,
		"200.0.0.1":   false,
		"2001:db8::1": true,
	} {
		if got := set.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %v, want %v", addr, got, want)
		}
	}
}

func TestIPRulesToSetGeoIP(t *testing.T) {
	t.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	cn, err := IPRulesToSet([]string{"geoip:cn"})
	if err != nil {
		t.Fatal(err)
	}
	if cn.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("geoip:cn contains 8.8.8.8")
	}
	if len(cn.Prefixes()) == 0 {
		t.Error("geoip:cn is empty")
	}

	notCN, err := IPRulesToSet([]string{"geoip:!cn"})
	if err != nil {
		t.Fatal(err)
	}
	if !notCN.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Error("geoip:!cn does not contain 8.8.8.8")
	}
	for _, p := range cn.Prefixes() {
		if notCN.OverlapsPrefix(p) {
			t.Fatalf("geoip:!cn overlaps %s of geoip:cn", p)
		}
	}
}

func TestIPRulesToSetInvalid(t *testing.T) {
	for _, rule := range []string{"10.0.0.0/33", "not-an-ip", "geoip:", "ext:missing.dat:x"} {
		if _, err := IPRulesToSet([]string{rule}); err == nil {
			t.Errorf("%q accepted", rule)
		}
	}
}
