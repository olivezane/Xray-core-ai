package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	coreconfig "github.com/xtls/xray-core/core/config"
	"github.com/xtls/xray-core/proxy/socks"
)

// SocksAccount is one user of a socks inbound, from the configuration model.
type SocksAccount = coreconfig.SocksAccount

func buildSocksAccount(v *coreconfig.SocksAccount) *socks.Account {
	return &socks.Account{
		Username: v.Username,
		Password: v.Password,
	}
}

const (
	AuthMethodNoAuth   = "noauth"
	AuthMethodUserPass = "password"
)

// SocksServerConfig is the settings of a socks inbound.
type SocksServerConfig struct {
	coreconfig.SocksServer
}

func (v *SocksServerConfig) Build() (any, error) {
	config := new(socks.ServerConfig)
	switch v.AuthMethod {
	case AuthMethodNoAuth:
		config.AuthType = socks.AuthType_NO_AUTH
	case AuthMethodUserPass:
		config.AuthType = socks.AuthType_PASSWORD
	default:
		config.AuthType = socks.AuthType_NO_AUTH
	}

	if v.Accounts != nil {
		v.Users = v.Accounts
	}
	// TODO: PB
	if len(v.Users) > 0 {
		config.Accounts = make(map[string]string, len(v.Users))
		for _, account := range v.Users {
			config.Accounts[account.Username] = account.Password
		}
	}

	config.UdpEnabled = v.UDP
	if v.Host != nil {
		config.Address = BuildAddress(v.Host)
	}

	config.UserLevel = v.UserLevel
	return config, nil
}

// SocksClientConfig is the settings of a socks outbound.
type SocksClientConfig struct {
	coreconfig.SocksClient
}

func (v *SocksClientConfig) Build() (any, error) {
	if v.LegacyServers != nil {
		return nil, errors.PrintRemovedFeatureError(`SOCKS outbound "settings.servers"`, `flat "settings" ("address", "port", ... directly in "settings")`)
	}
	config := new(socks.ClientConfig)

	server := &protocol.ServerEndpoint{
		Address: BuildAddress(&v.Address),
		Port:    uint32(v.Port),
	}
	if len(v.Username) > 0 {
		account := &SocksAccount{
			Username: v.Username,
			Password: v.Password,
		}
		user := &protocol.User{
			Level:   v.Level,
			Email:   v.Email,
			Account: serial.ToTypedMessage(buildSocksAccount(account)),
		}
		server.User = user
	}

	config.Server = server
	return config, nil
}
