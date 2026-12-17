package geodata

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"
)

func writeGeoIP(t *testing.T, dir string, cidr *net.IPNet) {
	t.Helper()
	ones, _ := cidr.Mask.Size()
	list := &GeoIPList{Entry: []*GeoIP{{Code: "TEST", Cidr: []*CIDR{{Ip: cidr.IP.To4(), Prefix: uint32(ones)}}}}}
	writeProto(t, filepath.Join(dir, "reload-ip.dat"), list)
}

func writeGeoSite(t *testing.T, dir, code, domain string) {
	t.Helper()
	list := &GeoSiteList{Entry: []*GeoSite{{Code: code, Domain: []*Domain{{Type: Domain_Full, Value: domain}}}}}
	writeProto(t, filepath.Join(dir, "reload-site.dat"), list)
}

func writeProto(t *testing.T, path string, m proto.Message) {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustCIDR(s string) *net.IPNet {
	_, cidr, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return cidr
}

// reloadFixture builds an IP and a domain matcher from geodata files in a
// fresh pair of registries.
func reloadFixture(t *testing.T) (dir string, ipReg *IPRegistry, domainReg *DomainRegistry, ip IPMatcher, domain DomainMatcher) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("xray.location.asset", dir)
	writeGeoIP(t, dir, mustCIDR("10.0.0.0/8"))
	writeGeoSite(t, dir, "TEST", "old.test")

	ipReg, domainReg = newIPRegistry(), newDomainRegistry()
	ipRules, err := ParseIPRules([]string{"ext:reload-ip.dat:test"})
	if err != nil {
		t.Fatal(err)
	}
	if ip, err = ipReg.BuildIPMatcher(ipRules); err != nil {
		t.Fatal(err)
	}
	domainRules, err := ParseDomainRules([]string{"ext:reload-site.dat:test"}, Domain_Substr)
	if err != nil {
		t.Fatal(err)
	}
	if domain, err = domainReg.BuildDomainMatcher(domainRules); err != nil {
		t.Fatal(err)
	}
	return
}

func TestReloadAllCommitsBoth(t *testing.T) {
	dir, ipReg, domainReg, ip, domain := reloadFixture(t)
	writeGeoIP(t, dir, mustCIDR("20.0.0.0/8"))
	writeGeoSite(t, dir, "TEST", "new.test")

	if err := reloadRegistries(ipReg, domainReg); err != nil {
		t.Fatal(err)
	}
	if ip.Match(net.ParseIP("10.1.1.1")) || !ip.Match(net.ParseIP("20.1.1.1")) {
		t.Fatal("IP matcher did not switch to the new GeoIP data")
	}
	if domain.MatchAny("old.test") || !domain.MatchAny("new.test") {
		t.Fatal("domain matcher did not switch to the new GeoSite data")
	}
}

func TestReloadAllKeepsBothWhenGeoSiteFails(t *testing.T) {
	dir, ipReg, domainReg, ip, domain := reloadFixture(t)
	writeGeoIP(t, dir, mustCIDR("20.0.0.0/8"))
	writeGeoSite(t, dir, "OTHER", "new.test") // The code the rule needs is gone.

	if err := reloadRegistries(ipReg, domainReg); err == nil {
		t.Fatal("reload succeeded with a GeoSite file missing the code")
	}
	if !ip.Match(net.ParseIP("10.1.1.1")) || ip.Match(net.ParseIP("20.1.1.1")) {
		t.Fatal("IP matcher switched to new data although the domain matchers failed")
	}
	if !domain.MatchAny("old.test") {
		t.Fatal("domain matcher lost its data")
	}
}

func TestReloadAllKeepsBothWhenGeoIPFails(t *testing.T) {
	dir, ipReg, domainReg, ip, domain := reloadFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "reload-ip.dat"), []byte{0x0a, 0x80}, 0o600); err != nil {
		t.Fatal(err)
	}
	writeGeoSite(t, dir, "TEST", "new.test")

	if err := reloadRegistries(ipReg, domainReg); err == nil {
		t.Fatal("reload succeeded with a corrupt GeoIP file")
	}
	if !ip.Match(net.ParseIP("10.1.1.1")) {
		t.Fatal("IP matcher lost its data")
	}
	if !domain.MatchAny("old.test") || domain.MatchAny("new.test") {
		t.Fatal("domain matcher switched to new data although the IP matchers failed")
	}
}

func TestReloadAllKeepsReverse(t *testing.T) {
	dir, ipReg, domainReg, ip, _ := reloadFixture(t)
	ip.SetReverse(true)
	writeGeoIP(t, dir, mustCIDR("20.0.0.0/8"))
	writeGeoSite(t, dir, "TEST", "new.test")
	if err := reloadRegistries(ipReg, domainReg); err != nil {
		t.Fatal(err)
	}
	if ip.Match(net.ParseIP("20.1.1.1")) || !ip.Match(net.ParseIP("10.1.1.1")) {
		t.Fatal("a reversed IP matcher lost its reverse on reload")
	}
}

func TestReloadAllConcurrentMatch(t *testing.T) {
	dir, ipReg, domainReg, ip, domain := reloadFixture(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = ip.Match(net.ParseIP("10.1.1.1"))
				_ = domain.MatchAny("old.test")
			}
		})
	}
	for i := range 10 {
		if i%2 == 0 {
			writeGeoIP(t, dir, mustCIDR("20.0.0.0/8"))
		} else {
			writeGeoIP(t, dir, mustCIDR("10.0.0.0/8"))
		}
		if err := reloadRegistries(ipReg, domainReg); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
}
