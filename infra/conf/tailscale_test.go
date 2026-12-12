package conf_test

import (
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
