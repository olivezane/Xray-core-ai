package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	coreconfig "github.com/xtls/xray-core/core/config"
	"github.com/xtls/xray-core/proxy/http"
)

// HTTPAccount is one user of an HTTP inbound, from the configuration model.
type HTTPAccount = coreconfig.HTTPAccount

func buildHTTPAccount(v *coreconfig.HTTPAccount) *http.Account {
	return &http.Account{
		Username: v.Username,
		Password: v.Password,
	}
}

// HTTPServerConfig is the settings of an HTTP inbound.
type HTTPServerConfig struct {
	coreconfig.HTTPServer
}

func (c *HTTPServerConfig) Build() (any, error) {
	config := &http.ServerConfig{
		AllowTransparent: c.Transparent,
		UserLevel:        c.UserLevel,
	}

	if c.Accounts != nil {
		c.Users = c.Accounts
	}
	// TODO: PB
	if len(c.Users) > 0 {
		config.Accounts = make(map[string]string)
		for _, account := range c.Users {
			config.Accounts[account.Username] = account.Password
		}
	}

	return config, nil
}

// HTTPClientConfig is the settings of an HTTP outbound.
type HTTPClientConfig struct {
	coreconfig.HTTPClient
}

func (v *HTTPClientConfig) Build() (any, error) {
	if v.LegacyServers != nil {
		return nil, errors.PrintRemovedFeatureError(`HTTP outbound "settings.servers"`, `flat "settings" ("address", "port", ... directly in "settings")`)
	}
	config := new(http.ClientConfig)

	server := &protocol.ServerEndpoint{
		Address: BuildAddress(&v.Address),
		Port:    uint32(v.Port),
	}
	if len(v.Username) > 0 {
		account := &HTTPAccount{
			Username: v.Username,
			Password: v.Password,
		}
		user := &protocol.User{
			Level:   v.Level,
			Email:   v.Email,
			Account: serial.ToTypedMessage(buildHTTPAccount(account)),
		}
		server.User = user
	}

	config.Server = server
	config.Header = make([]*http.Header, 0, 32)
	for key, value := range v.Headers {
		config.Header = append(config.Header, &http.Header{
			Key:   key,
			Value: value,
		})
	}
	return config, nil
}
