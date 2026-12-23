package conf_test

import (
	"encoding/json"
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

func TestEBPFConfigInvalid(t *testing.T) {
	for _, settings := range []string{
		`{"localInterfaces": []}`,
		`{"localInterfaces": [""]}`,
		`{"forwardInterfaces": ["auto"]}`,
		`{"network": "unix"}`,
		`{"network": []}`,
		`{"excludeIP": ["example.com"]}`,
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
