package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tailscale"
	"google.golang.org/protobuf/proto"
)

// TailscaleConfig is the settings of a tailscale outbound.
type TailscaleConfig struct {
	Hostname               string      `json:"hostname"`
	AuthKey                string      `json:"authKey"`
	ControlURL             string      `json:"controlUrl"`
	StateDir               string      `json:"stateDir"`
	Ephemeral              bool        `json:"ephemeral"`
	ExitNode               string      `json:"exitNode"`
	ExitNodeAllowLANAccess bool        `json:"exitNodeAllowLanAccess"`
	AcceptRoutes           bool        `json:"acceptRoutes"`
	AdvertiseTags          *StringList `json:"advertiseTags"`
	Port                   uint16      `json:"port"`
}

func (c *TailscaleConfig) Build() (proto.Message, error) {
	if c.ExitNodeAllowLANAccess && c.ExitNode == "" {
		return nil, errors.New("tailscale: exitNodeAllowLanAccess needs an exitNode")
	}
	var tags []string
	if c.AdvertiseTags != nil {
		tags = []string(*c.AdvertiseTags)
	}
	return &tailscale.Config{
		Hostname:               c.Hostname,
		AuthKey:                c.AuthKey,
		ControlUrl:             c.ControlURL,
		StateDir:               c.StateDir,
		Ephemeral:              c.Ephemeral,
		ExitNode:               c.ExitNode,
		ExitNodeAllowLanAccess: c.ExitNodeAllowLANAccess,
		AcceptRoutes:           c.AcceptRoutes,
		AdvertiseTags:          tags,
		Port:                   uint32(c.Port),
	}, nil
}
