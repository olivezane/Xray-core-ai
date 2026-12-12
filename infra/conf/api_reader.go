package conf

import (
	"bytes"

	"github.com/MoeForge/moego/json"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
)

// apiReader is the rest.ConfigReader of the HTTP API: it reads posted JSON with
// the same builders a configuration file goes through, so that what is posted
// is exactly what would be written in config.json.
type apiReader struct{}

// items reads data as a list: a JSON array, the array under key of an object
// that has it, or a single object.
func items(data []byte, key string) ([]json.RawMessage, error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, errors.New("expected a JSON object or array").Base(err)
	}
	if inner, ok := wrapper[key]; ok && key != "" {
		return items(inner, "")
	}
	return []json.RawMessage{data}, nil
}

func (apiReader) Inbounds(data []byte) ([]*core.InboundHandlerConfig, error) {
	list, err := items(data, "inbounds")
	if err != nil {
		return nil, err
	}
	out := make([]*core.InboundHandlerConfig, 0, len(list))
	for i, raw := range list {
		var c InboundDetourConfig
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, errors.New("inbound #", i, " is not an inbound").Base(err)
		}
		built, err := c.Build()
		if err != nil {
			return nil, errors.New("inbound #", i, " ", c.Tag).Base(err)
		}
		out = append(out, built)
	}
	return out, nil
}

func (apiReader) Outbounds(data []byte) ([]*core.OutboundHandlerConfig, error) {
	list, err := items(data, "outbounds")
	if err != nil {
		return nil, err
	}
	out := make([]*core.OutboundHandlerConfig, 0, len(list))
	for i, raw := range list {
		var c OutboundDetourConfig
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, errors.New("outbound #", i, " is not an outbound").Base(err)
		}
		built, err := c.Build()
		if err != nil {
			return nil, errors.New("outbound #", i, " ", c.Tag).Base(err)
		}
		out = append(out, built)
	}
	return out, nil
}

// Routing reads a "routing" block ({"rules": [...], "balancers": [...]}), a
// list of rules, or a single rule.
func (apiReader) Routing(data []byte) (*router.Config, error) {
	data = bytes.TrimSpace(data)
	var c RouterConfig
	var probe map[string]json.RawMessage
	switch {
	case len(data) > 0 && data[0] == '[':
		if err := json.Unmarshal(data, &c.RuleList); err != nil {
			return nil, errors.New("expected a list of rules").Base(err)
		}
	case json.Unmarshal(data, &probe) == nil && (probe["rules"] != nil || probe["balancers"] != nil):
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, errors.New("not a routing block").Base(err)
		}
	default:
		c.RuleList = []json.RawMessage{data}
	}
	if c.DomainStrategy != nil || c.Script != "" {
		return nil, errors.New("domainStrategy and script are part of the configuration, not of the rules: they cannot change at runtime")
	}
	return c.Build()
}

// Users reads clients for an inbound whose built settings are inboundSettings,
// by building them the way the inbound's "clients" are built.
func (apiReader) Users(inboundSettings any, data []byte) ([]*protocol.User, error) {
	clients, err := items(data, "clients")
	if err != nil {
		return nil, err
	}
	settings := map[string]any{"clients": clients}
	var c interface{ Build() (any, error) }
	switch s := inboundSettings.(type) {
	case *vlessin.Config:
		settings["decryption"] = "none" // the server's, not the users'
		c = new(VLessInboundConfig)
	case *vmessin.Config:
		c = new(VMessInboundConfig)
	case *trojan.ServerConfig:
		c = new(TrojanServerConfig)
	case *shadowsocks.ServerConfig:
		c = new(ShadowsocksServerConfig)
	case *shadowsocks_2022.MultiUserServerConfig:
		settings["method"], settings["password"] = s.Method, s.Key
		c = new(ShadowsocksServerConfig)
	case *hysteria.ServerConfig:
		settings["version"] = 2
		c = new(HysteriaServerConfig)
	case *masque.ServerConfig:
		settings["address"] = s.Address
		c = new(MasqueServerConfig)
	default:
		return nil, errors.New("this inbound's users cannot be managed")
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, errors.New("not a client of this inbound").Base(err)
	}
	built, err := c.Build()
	if err != nil {
		return nil, err
	}
	users, _ := InboundUsers(built)
	return users, nil
}

// InboundUsers returns the users built inbound settings carry; ok is false for
// an inbound that has no users.
func InboundUsers(settings any) (users []*protocol.User, ok bool) {
	switch ty := settings.(type) {
	case *vmessin.Config:
		return ty.User, true
	case *vlessin.Config:
		return ty.Users, true
	case *trojan.ServerConfig:
		return ty.Users, true
	case *shadowsocks.ServerConfig:
		return ty.Users, true
	case *shadowsocks_2022.MultiUserServerConfig:
		return ty.Users, true
	case *masque.ServerConfig:
		return ty.Users, true
	case *hysteria.ServerConfig:
		return ty.Users, true
	}
	return nil, false
}
