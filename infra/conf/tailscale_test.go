package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/tailscale"
)

func TestTailscaleConfig(t *testing.T) {
	creator := func() Buildable {
		return new(TailscaleConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"hostname": "xray-node",
				"authKey": "tskey-auth-xxxx",
				"controlUrl": "https://headscale.example.com",
				"stateDir": "/var/lib/xray/tailscale",
				"ephemeral": true,
				"exitNode": "exit",
				"exitNodeAllowLanAccess": true,
				"acceptRoutes": true,
				"advertiseTags": ["tag:xray"],
				"port": 41641
			}`,
			Parser: loadJSON(creator),
			Output: &tailscale.Config{
				Hostname:               "xray-node",
				AuthKey:                "tskey-auth-xxxx",
				ControlURL:             "https://headscale.example.com",
				StateDir:               "/var/lib/xray/tailscale",
				Ephemeral:              true,
				ExitNode:               "exit",
				ExitNodeAllowLANAccess: true,
				AcceptRoutes:           true,
				AdvertiseTags:          []string{"tag:xray"},
				Port:                   41641,
			},
		},
		{
			Input:  `{}`,
			Parser: loadJSON(creator),
			Output: &tailscale.Config{},
		},
	})

	if _, err := loadJSON(creator)(`{"exitNodeAllowLanAccess": true}`); err == nil {
		t.Fatal("exitNodeAllowLanAccess without an exitNode was accepted")
	}
}

func TestTailscaleNameServerNeedsTailscaleOutbound(t *testing.T) {
	const outbounds = `"outbounds": [
		{"protocol": "freedom", "tag": "direct"},
		{"protocol": "tailscale", "tag": "tailnet"}
	]`
	for _, test := range []struct {
		name    string
		address string
		wantErr string
	}{
		{"tailscale outbound", "tailscale://tailnet", ""},
		{"no such tag", "tailscale://tailnte", "no tailscale outbound is tagged tailnte"},
		{"other protocol", "tailscale://direct", "is a freedom outbound"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := new(Config)
			input := `{"dns": {"servers": [{"address": "` + test.address + `", "domains": ["domain:ts.net"]}]}, ` + outbounds + `}`
			if err := json.Unmarshal([]byte(input), config); err != nil {
				t.Fatal(err)
			}
			_, err := config.Build()
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Build() error = %v, want one mentioning %q", err, test.wantErr)
			}
		})
	}
}
