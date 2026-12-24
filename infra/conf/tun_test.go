package conf_test

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/tun"
	"go4.org/netipx"
	"google.golang.org/protobuf/proto"
)

func TestTunConfigAutoSystem(t *testing.T) {
	creator := func() Buildable {
		return new(TunConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input:  `{"name": "xray0"}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500},
		},
		{
			Input:  `{"name": "xray0", "gateway": ["10.0.0.1/24"], "autoSystemDnsToGateway": true}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, Gateway: []string{"10.0.0.1/24"}, AutoSystemDnsToGateway: true},
		},
		{
			Input:  `{"name": "xray0", "forwardEcho": true}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, ForwardEcho: true},
		},
		{
			Input:  `{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["dns", "misconfigtun"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, DNS: []string{"1.1.1.1"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"53", "853", "windnsclient", "misconfigtun"}},
		},
		{
			Input:  `{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["DNS"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, DNS: []string{"1.1.1.1"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"53", "853", "windnsclient"}},
		},
		{
			Input:  `{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["TCP/853", "udp/853", "tcp/0853"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"tcp/853", "udp/853"}},
		},
		{
			Input:  `{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["All", "UDP", "tcp/8000-9000", "icmp"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, DNS: []string{"1.1.1.1"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"all", "udp", "tcp/8000-9000", "icmp"}},
		},
		{
			Input:  `{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["AllExceptLAN"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, DNS: []string{"1.1.1.1"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"allexceptlan", "53", "853", "windnsclient"}},
		},
		{
			Input:  `{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["1.1.1.1/24:TCP/853", "[2001:DB8::/32]:udp/10-20", "[::/0]:ICMP", "853"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"1.1.1.0/24:tcp/853", "[2001:db8::/32]:udp/10-20", "[::/0]:icmp", "853"}},
		},
		{
			Input:  `{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["0.0.0.0/0:dns", "[::/0]:All", "53"]}`,
			Parser: loadJSON(creator),
			Output: &tun.Config{Name: "xray0", Desc: "Wintun", MTU: 1500, DNS: []string{"1.1.1.1"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoOutboundsInterface: "auto", AutoSystemWfpBlockLeak: []string{"0.0.0.0/0:53", "0.0.0.0/0:853", "0.0.0.0/0:windnsclient", "[::/0]:all", "53"}},
		},
	})
}

// TestTunConfigAutoSystemNeeds checks that an option is rejected without the
// setting it needs, only on the system it takes effect on.
func TestTunConfigAutoSystemNeeds(t *testing.T) {
	for _, c := range []struct {
		input string
		goos  []string // where it is rejected
	}{
		{`{"name": "xray0", "autoSystemWfpBlockLeak": ["misconfigtun"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["misconfigtun"]}`, nil},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["dns"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["udp/53"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["windnsclient"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["tcp/853", "udp/853"]}`, nil},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["all"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["udp"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["tcp/50-60"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["tcp/54-60", "icmp"]}`, nil},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["53"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["50-60"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["[::/0]:udp/53"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["1.1.1.1/32:dns"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["[2001:db8::/32]:all"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["0.0.0.0/0:windnsclient"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["0.0.0.0/0:tcp/853", "1.1.1.0/24:icmp", "[::/0]:misconfigtun", "54-60"]}`, nil},
		{`{"name": "xray0", "autoSystemWfpBlockLeak": ["[::/0]:misconfigtun"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemWfpBlockLeak": ["all"]}`, []string{"windows"}},
		{`{"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["allexceptlan"]}`, []string{"windows"}},
		{`{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["allexceptlan"]}`, nil},
		{`{"name": "xray0", "autoSystemDnsToGateway": true}`, []string{"linux", "freebsd"}},
	} {
		config := new(TunConfig)
		if err := json.Unmarshal([]byte(c.input), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); (err != nil) != slices.Contains(c.goos, runtime.GOOS) {
			t.Errorf("%s on %s: error = %v", c.input, runtime.GOOS, err)
		}
	}
}

func TestTunConfigAutoSystemWfpBlockLeakUnknown(t *testing.T) {
	// With the settings the values need on Windows, so that only an unknown
	// one fails.
	build := func(value string) error {
		config := new(TunConfig)
		if err := json.Unmarshal([]byte(`{"name": "xray0", "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemWfpBlockLeak": ["dns", "`+value+`"]}`), config); err != nil {
			t.Fatal(err)
		}
		_, err := config.Build()
		return err
	}
	if err := build("1.1.1.0/24:53"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"ip", "tcp/0", "tcp/0-10", "icmp/1", "udp/20-10", "0", "20-10", "53/tcp", "tcpv4", "ipv4:udp", "1.1.1.1:53", "2001:db8::/32:53", "[1.1.1.0/24]:53", "[::ffff:1.1.1.0/120]:53", "1.1.1.0/24"} {
		if build(value) == nil {
			t.Errorf("autoSystemWfpBlockLeak value %q was accepted", value)
		}
	}
}

// TestTunConfigGUID checks that a guid is read, written back in the canonical
// form, and rejected unless it is one, on every system, even though only
// Windows gives the TUN a GUID.
func TestTunConfigGUID(t *testing.T) {
	build := func(guid string) (*tun.Config, error) {
		config := new(TunConfig)
		if err := json.Unmarshal([]byte(`{"name": "xray0", "guid": "`+guid+`"}`), config); err != nil {
			t.Fatal(err)
		}
		message, err := config.Build()
		if err != nil {
			return nil, err
		}
		return message.(*tun.Config), nil
	}

	if config, err := build("6ba7b810-9dad-11d1-80b4-00c04fd430c8"); err != nil {
		t.Fatal(err)
	} else if config.GUID != "6ba7b810-9dad-11d1-80b4-00c04fd430c8" {
		t.Errorf("guid = %q, want it kept", config.GUID)
	}
	if config, err := build("6BA7B810-9DAD-11D1-80B4-00C04FD430C8"); err != nil {
		t.Fatal(err)
	} else if config.GUID != "6ba7b810-9dad-11d1-80b4-00c04fd430c8" {
		t.Errorf("guid = %q, want it lowercased", config.GUID)
	}
	if config, err := build(""); err != nil {
		t.Fatal(err)
	} else if config.GUID != "" {
		t.Errorf("guid = %q, want it empty, as the adapter GUID is derived from the name then", config.GUID)
	}
	for _, guid := range []string{
		"xray0",
		"6ba7b810-9dad-11d1-80b4-00c04fd430c",
		"6ba7b8109-dad-11d1-80b4-00c04fd430c8", // the right length, a hyphen out of place
		"6ba7b8109dad11d180b400c04fd430c8",
		"{6ba7b810-9dad-11d1-80b4-00c04fd430c8}",
		"urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"6ba7b810-9dad-11d1-80b4-00c04fd430cg",
	} {
		if _, err := build(guid); err == nil {
			t.Errorf("guid %q was accepted", guid)
		}
	}
}

func buildTun(t *testing.T, input string) (*tun.Config, error) {
	t.Helper()
	config := new(TunConfig)
	if err := json.Unmarshal([]byte(input), config); err != nil {
		t.Fatal(err)
	}
	message, err := config.Build()
	if err != nil {
		return nil, err
	}
	return message.(*tun.Config), nil
}

// TestTunConfigSystemRoutes checks that the routes are what is included less what is
// excluded, written as the routing rules write addresses, and that a list of CIDRs
// alone is kept as it is.
func TestTunConfigSystemRoutes(t *testing.T) {
	for _, c := range []struct {
		input string
		want  []string
	}{
		{`{"autoSystemRoutingTable": ["10.0.0.1/8", "0.0.0.0/0"]}`, []string{"10.0.0.1/8", "0.0.0.0/0"}},
		{`{"autoSystemRoutingTable": ["1.1.1.1", "10.0.0.0/8", "10.1.0.0/16"]}`, []string{"1.1.1.1/32", "10.0.0.0/8"}},
		{`{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemRoutingTableExclude": ["128.0.0.0/1"]}`, []string{"0.0.0.0/1"}},
		{`{"autoSystemRoutingTable": ["0.0.0.0/0", "::/0"], "autoSystemRoutingTableExclude": ["0.0.0.0/1", "128.0.0.0/2", "::/1"]}`, []string{"192.0.0.0/2", "8000::/1"}},
		{`{"autoSystemRoutingTable": ["!0.0.0.0/1"], "autoSystemRoutingTableExclude": ["::/0"]}`, []string{"128.0.0.0/1"}},
	} {
		config, err := buildTun(t, c.input)
		if err != nil {
			t.Fatalf("%s: %v", c.input, err)
		}
		if !slices.Equal(config.AutoSystemRoutingTable, c.want) {
			t.Errorf("%s: routes = %v, want %v", c.input, config.AutoSystemRoutingTable, c.want)
		}
		if config.AutoOutboundsInterface != "auto" {
			t.Errorf("%s: autoOutboundsInterface = %q, want auto", c.input, config.AutoOutboundsInterface)
		}
	}

	for _, input := range []string{
		`{"autoSystemRoutingTableExclude": ["10.0.0.0/8"]}`,
		`{"autoSystemRoutingTable": ["10.0.0.0/8"], "autoSystemRoutingTableExclude": ["0.0.0.0/0"]}`,
		`{"autoSystemRoutingTable": ["10.0.0.0/33"], "autoSystemRoutingTableExclude": ["10.0.0.0/9"]}`,
		`{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemRoutingTableExclude": ["nothing"]}`,
		`{"autoSystemRoutingTable": ["geoip:"]}`,
	} {
		if _, err := buildTun(t, input); err == nil {
			t.Errorf("%s was accepted", input)
		}
	}
}

func TestTunConfigSystemRoutesGeoIP(t *testing.T) {
	t.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	config, err := buildTun(t, `{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemRoutingTableExclude": ["geoip:private", "geoip:cn"]}`)
	if err != nil {
		t.Fatal(err)
	}
	var b netipx.IPSetBuilder
	for _, route := range config.AutoSystemRoutingTable {
		b.AddPrefix(netip.MustParsePrefix(route))
	}
	routes, _ := b.IPSet()
	for addr, want := range map[string]bool{
		"8.8.8.8":         true,
		"192.168.1.1":     false,
		"10.1.2.3":        false,
		"114.114.114.114": false,
		"2001:db8::1":     false, // nothing of IPv6 was included
	} {
		if got := routes.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s routed = %v, want %v", addr, got, want)
		}
	}
}

// TestTunConfigAndroidApps checks that the apps and users are kept, checked
// everywhere, and need routes on Android, where they take effect.
func TestTunConfigAndroidApps(t *testing.T) {
	config, err := buildTun(t, `{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemIncludePackage": ["com.android.chrome"], "autoSystemExcludePackage": ["com.tencent.mm"], "autoSystemAndroidUser": [0, 10]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(config.AutoSystemIncludePackage, []string{"com.android.chrome"}) ||
		!slices.Equal(config.AutoSystemExcludePackage, []string{"com.tencent.mm"}) ||
		!slices.Equal(config.AutoSystemAndroidUser, []uint32{0, 10}) {
		t.Fatalf("apps not kept: %+v", config)
	}

	_, err = buildTun(t, `{"autoSystemExcludePackage": ["com.tencent.mm"]}`)
	if (err != nil) != (runtime.GOOS == "android") {
		t.Errorf("apps without routes on %s: error = %v", runtime.GOOS, err)
	}

	for _, input := range []string{
		`{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemIncludePackage": ["com.example app"]}`,
		`{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemExcludePackage": [""]}`,
		`{"autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemAndroidUser": [42949]}`,
	} {
		if _, err := buildTun(t, input); err == nil {
			t.Errorf("%s was accepted", input)
		}
	}
}

// TestTunConfigSelection checks whose traffic is chosen for the routes, which only has an effect on Linux.
func TestTunConfigSelection(t *testing.T) {
	const input = `{"autoSystemRoutingTable": ["0.0.0.0/0"],
		"autoSystemIncludeUser": ["root", "1000-1999"], "autoSystemExcludeUser": "1001",
		"autoSystemIncludeInterface": ["br-lan"], "autoSystemExcludeInterface": ["docker0"],
		"autoSystemIncludeSource": ["192.168.1.0/25", "192.168.1.128/25"], "autoSystemExcludeSource": ["192.168.1.2"],
		"autoSystemExcludePort": "22,6881-6889", "autoSystemExcludeSourcePort": 443}`
	config, err := buildTun(t, input)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		if len(config.AutoSystemIncludeUser) > 0 || len(config.AutoSystemExcludePort) > 0 {
			t.Errorf("chosen on %s: %v", runtime.GOOS, config)
		}
		return
	}
	want := &tun.Config{
		AutoSystemIncludeUser:       []*tun.UserRange{{From: 0, To: 0}, {From: 1000, To: 1999}},
		AutoSystemExcludeUser:       []*tun.UserRange{{From: 1001, To: 1001}},
		AutoSystemIncludeInterface:  []string{"br-lan"},
		AutoSystemExcludeInterface:  []string{"docker0"},
		AutoSystemIncludeSource:     []string{"192.168.1.0/24"},
		AutoSystemExcludeSource:     []string{"192.168.1.2/32"},
		AutoSystemExcludePort:       []*net.PortRange{{From: 22, To: 22}, {From: 6881, To: 6889}},
		AutoSystemExcludeSourcePort: []*net.PortRange{{From: 443, To: 443}},
		// not of the choice
		Name: config.Name, Desc: "Wintun", MTU: 1500, AutoOutboundsInterface: "auto", AutoSystemRoutingTable: []string{"0.0.0.0/0"},
	}
	if !proto.Equal(config, want) {
		t.Errorf("config = %v, want %v", config, want)
	}

	for _, setting := range []string{
		`"autoSystemIncludeUser": ["no such user"]`,
		`"autoSystemExcludeUser": ["2000-1000"]`,
		`"autoSystemIncludeInterface": [""]`,
		`"autoSystemExcludeInterface": ["longer-than-the-kernel-takes"]`,
		`"autoSystemIncludeSource": ["nothing"]`,
		`"autoSystemExcludeSource": ["10.0.0.0/33"]`,
		`"autoSystemExcludePort": "0-10"`,
	} {
		if _, err := buildTun(t, `{"autoSystemRoutingTable": ["0.0.0.0/0"], `+setting+`}`); err == nil {
			t.Errorf("%s was accepted", setting)
		}
	}
	if _, err := buildTun(t, `{"autoSystemExcludePort": 22}`); err == nil {
		t.Error("a choice without autoSystemRoutingTable was accepted")
	}
}
