package conf

import (
	"github.com/xtls/xray-core/common/errors"
	coreconfig "github.com/xtls/xray-core/core/config"
	"github.com/xtls/xray-core/proxy/tailscale"
)

// TailscaleConfig is the settings of a tailscale outbound.
type TailscaleConfig struct {
	coreconfig.Tailscale
}

func (c *TailscaleConfig) Build() (any, error) {
	if c.ExitNodeAllowLANAccess && c.ExitNode == "" {
		return nil, errors.New("tailscale: exitNodeAllowLanAccess needs an exitNode")
	}
	var tags []string
	if c.AdvertiseTags != nil {
		tags = []string(c.AdvertiseTags)
	}
	return &tailscale.Config{
		Hostname:               c.Hostname,
		AuthKey:                c.AuthKey,
		ControlURL:             c.ControlURL,
		StateDir:               c.StateDir,
		Ephemeral:              c.Ephemeral,
		ExitNode:               c.ExitNode,
		ExitNodeAllowLANAccess: c.ExitNodeAllowLANAccess,
		AcceptRoutes:           c.AcceptRoutes,
		AdvertiseTags:          tags,
		Port:                   uint32(c.Port),
	}, nil
}
