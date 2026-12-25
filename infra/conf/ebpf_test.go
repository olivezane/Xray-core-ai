package conf_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/ebpf"
)

func buildEBPF(t *testing.T, settings string) (*ebpf.Config, error) {
	t.Helper()
	config := new(EBPFConfig)
	if err := json.Unmarshal([]byte(settings), config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		return nil, err
	}
	return built.(*ebpf.Config), nil
}

func TestEBPFConfigDefaults(t *testing.T) {
	config, err := buildEBPF(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(config.LocalInterfaces, []string{"auto"}) || len(config.ForwardInterfaces) != 0 {
		t.Error("interfaces: ", config.LocalInterfaces, config.ForwardInterfaces)
	}
	if !slices.Equal(config.Networks, []net.Network{net.Network_TCP, net.Network_UDP}) {
		t.Error("networks: ", config.Networks)
	}
	want := []string{"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"}
	if !slices.Equal(config.ExcludedIp, want) {
		t.Error("excluded: ", config.ExcludedIp)
	}

	// a gateway only takes its own traffic if it is told to
	if config, err = buildEBPF(t, `{"forwardInterfaces": "br-lan"}`); err != nil {
		t.Fatal(err)
	}
	if len(config.LocalInterfaces) != 0 || !slices.Equal(config.ForwardInterfaces, []string{"br-lan"}) {
		t.Error("interfaces: ", config.LocalInterfaces, config.ForwardInterfaces)
	}
}

func TestEBPFConfigIP(t *testing.T) {
	for settings, want := range map[string][]string{
		`{"excludeIP": []}`:                                                             {},
		`{"excludeIP": ["1.1.1.1", "2001:db8::/32"]}`:                                   {"1.1.1.1/32", "2001:db8::/32"},
		`{"includeIP": ["0.0.0.0/1", "::/0"], "excludeIP": []}`:                         {"128.0.0.0/1"},
		`{"includeIP": ["0.0.0.0/1"], "excludeIP": ["64.0.0.0/2"]}`:                     {"64.0.0.0/2", "128.0.0.0/1", "::/0"},
		`{"includeIP": ["!128.0.0.0/1"], "excludeIP": ["0.0.0.0/2", "192.168.0.0/16"]}`: {"0.0.0.0/2", "128.0.0.0/1"},
	} {
		config, err := buildEBPF(t, settings)
		if err != nil {
			t.Error(settings, err)
			continue
		}
		if !slices.Equal(config.ExcludedIp, want) {
			t.Errorf("%s: got %v, want %v", settings, config.ExcludedIp, want)
		}
	}
}

func TestEBPFConfigPorts(t *testing.T) {
	for settings, want := range map[string]string{
		`{}`:                                   "",
		`{"excludePort": 22}`:                  "22-22 ",
		`{"excludePort": "6881-6889,22,6890"}`: "22-22 6881-6890 ",
		`{"includePort": "80,443"}`:            "0-79 81-442 444-65535 ",
		`{"includePort": "1-65535", "excludePort": "100-65535"}`: "0-0 100-65535 ",
	} {
		config, err := buildEBPF(t, settings)
		if err != nil {
			t.Error(settings, err)
			continue
		}
		var got string
		for _, r := range config.ExcludedPort {
			got += fmt.Sprintf("%d-%d ", r.From, r.To)
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", settings, got, want)
		}
	}
}

func TestEBPFConfigApps(t *testing.T) {
	config, err := buildEBPF(t, `{"includeUser": ["1000-1999", "0"], "excludeUser": "1001", "excludePackage": ["com.example.app"], "androidUser": [10]}`)
	if err != nil {
		t.Fatal(err)
	}
	if u := config.IncludedUser; len(u) != 2 || u[0].From != 1000 || u[0].To != 1999 || u[1].From != 0 || u[1].To != 0 {
		t.Error("included users: ", u)
	}
	if u := config.ExcludedUser; len(u) != 1 || u[0].From != 1001 || u[0].To != 1001 {
		t.Error("excluded users: ", u)
	}
	if !slices.Equal(config.ExcludedPackage, []string{"com.example.app"}) || !slices.Equal(config.AndroidUser, []uint32{10}) {
		t.Error("packages: ", config.ExcludedPackage, config.AndroidUser)
	}
}

func TestEBPFConfigSources(t *testing.T) {
	config, err := buildEBPF(t, `{"forwardInterfaces": "br-lan", "includeSource": ["192.168.1.0/30", "AA-BB-CC-DD-EE-FF"], "excludeSource": ["192.168.1.2", "00:11:22:33:44:55"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.168.1.0/31", "192.168.1.3/32", "aa:bb:cc:dd:ee:ff"}; !slices.Equal(config.IncludedSource, want) {
		t.Errorf("included: got %v, want %v", config.IncludedSource, want)
	}
	if want := []string{"192.168.1.2/32", "00:11:22:33:44:55"}; !slices.Equal(config.ExcludedSource, want) {
		t.Errorf("excluded: got %v, want %v", config.ExcludedSource, want)
	}
}

func TestEBPFConfigHotspot(t *testing.T) {
	for settings, local := range map[string][]string{
		`{"hotspot": true, "excludeSource": "192.168.1.2"}`: {"auto"},
		`{"hotspot": true, "localInterfaces": []}`:          nil,
		`{"hotspot": true, "forwardInterfaces": "br-lan"}`:  nil,
	} {
		config, err := buildEBPF(t, settings)
		if err != nil {
			t.Error(settings, err)
			continue
		}
		if !config.Hotspot || !slices.Equal(config.LocalInterfaces, local) {
			t.Errorf("%s: got %v, %v", settings, config.Hotspot, config.LocalInterfaces)
		}
	}
	if config, err := buildEBPF(t, `{}`); err != nil || config.Hotspot {
		t.Error("on by default: ", config, err)
	}
}

func TestEBPFConfigInvalid(t *testing.T) {
	for _, settings := range []string{
		`{"localInterfaces": []}`,
		`{"localInterfaces": [""]}`,
		`{"forwardInterfaces": ["auto"]}`,
		`{"network": "unix"}`,
		`{"network": []}`,
		`{"excludeIP": ["example.com"]}`,
		`{"includeUser": ["no such user"]}`,
		`{"excludeUser": ["20-10"]}`,
		`{"includePackage": ["com.example app"]}`,
		`{"includeSource": ["192.168.1.0/24"]}`,
		`{"forwardInterfaces": "br-lan", "includeUser": "0"}`,
		`{"forwardInterfaces": "br-lan", "excludeSource": ["example.com"]}`,
		`{"forwardInterfaces": "br-lan", "includeSource": ["192.168.1.0/24"], "excludeSource": ["192.168.0.0/16"]}`,
	} {
		if config, err := buildEBPF(t, settings); err == nil {
			t.Errorf("%s: got %v", settings, config)
		}
	}
}

func TestEBPFInboundNeedsNoPort(t *testing.T) {
	config := new(InboundDetourConfig)
	if err := json.Unmarshal([]byte(`{"protocol": "ebpf", "tag": "in"}`), config); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}
}
