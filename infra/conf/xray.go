package conf

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

var (
	inboundConfigLoader = NewJSONConfigLoader(ConfigCreatorCache{
		"tunnel":        func() interface{} { return new(DokodemoConfig) },
		"dokodemo-door": func() interface{} { return new(DokodemoConfig) },
		"http":          func() interface{} { return new(HTTPServerConfig) },
		"shadowsocks":   func() interface{} { return new(ShadowsocksServerConfig) },
		"mixed":         func() interface{} { return new(SocksServerConfig) },
		"socks":         func() interface{} { return new(SocksServerConfig) },
		"vless":         func() interface{} { return new(VLessInboundConfig) },
		"vmess":         func() interface{} { return new(VMessInboundConfig) },
		"trojan":        func() interface{} { return new(TrojanServerConfig) },
		"wireguard":     func() interface{} { return &WireGuardConfig{IsClient: false} },
		"hysteria":      func() interface{} { return new(HysteriaServerConfig) },
		"masque":        func() interface{} { return new(MasqueServerConfig) },
		"tun":           func() interface{} { return new(TunConfig) },
		"ebpf":          func() interface{} { return new(EBPFConfig) },
	}, "protocol", "settings")

	outboundConfigLoader = NewJSONConfigLoader(ConfigCreatorCache{
		"block":       func() interface{} { return new(BlackholeConfig) },
		"blackhole":   func() interface{} { return new(BlackholeConfig) },
		"loopback":    func() interface{} { return new(LoopbackConfig) },
		"direct":      func() interface{} { return new(FreedomConfig) },
		"freedom":     func() interface{} { return new(FreedomConfig) },
		"http":        func() interface{} { return new(HTTPClientConfig) },
		"shadowsocks": func() interface{} { return new(ShadowsocksClientConfig) },
		"socks":       func() interface{} { return new(SocksClientConfig) },
		"vless":       func() interface{} { return new(VLessOutboundConfig) },
		"vmess":       func() interface{} { return new(VMessOutboundConfig) },
		"trojan":      func() interface{} { return new(TrojanClientConfig) },
		"hysteria":    func() interface{} { return new(HysteriaClientConfig) },
		"masque":      func() interface{} { return new(MasqueClientConfig) },
		"dns":         func() interface{} { return new(DNSOutboundConfig) },
		"wireguard":   func() interface{} { return &WireGuardConfig{IsClient: true} },
		"tailscale":   func() interface{} { return new(TailscaleConfig) },
	}, "protocol", "settings")
)

type SniffingConfig struct {
	Enabled         bool       `json:"enabled"`
	DestOverride    StringList `json:"destOverride"`
	DomainsExcluded StringList `json:"domainsExcluded"`
	IPsExcluded     StringList `json:"ipsExcluded"`
	MetadataOnly    bool       `json:"metadataOnly"`
	RouteOnly       bool       `json:"routeOnly"`
}

// Build implements Buildable.
func (c *SniffingConfig) Build() (*proxyman.SniffingConfig, error) {
	var protocols []string
	for _, protocol := range c.DestOverride {
		switch strings.ToLower(protocol) {
		case "http":
			protocols = append(protocols, "http")
		case "tls", "https", "ssl":
			protocols = append(protocols, "tls")
		case "quic":
			protocols = append(protocols, "quic")
		case "fakedns", "fakedns+others":
			protocols = append(protocols, "fakedns")
		default:
			return nil, errors.New("unknown protocol: ", protocol)
		}
	}

	domains, err := geodata.ParseDomainRules(c.DomainsExcluded, geodata.Domain_Substr)
	if err != nil {
		return nil, err
	}

	ips, err := geodata.ParseIPRules(c.IPsExcluded)
	if err != nil {
		return nil, err
	}

	return &proxyman.SniffingConfig{
		Enabled:             c.Enabled,
		DestinationOverride: protocols,
		DomainsExcluded:     domains,
		IpsExcluded:         ips,
		MetadataOnly:        c.MetadataOnly,
		RouteOnly:           c.RouteOnly,
	}, nil
}

type InboundDetourConfig struct {
	// Source names the config file the inbound was read from, for messages.
	Source         string           `json:"-"`
	Protocol       string           `json:"protocol"`
	PortList       *PortList        `json:"port"`
	ListenOn       *Address         `json:"listen"`
	Settings       *json.RawMessage `json:"settings"`
	Tag            string           `json:"tag"`
	StreamSetting  *StreamConfig    `json:"streamSettings"`
	SniffingConfig *SniffingConfig  `json:"sniffing"`
}

// Build implements Buildable.
func (c *InboundDetourConfig) Build() (*configpb.InboundHandlerConfig, error) {
	receiverSettings := &proxyman.ReceiverConfig{}

	// TUN and eBPF inbounds don't need port configuration as they use network interfaces instead
	if protocol := strings.ToLower(c.Protocol); protocol == "tun" || protocol == "ebpf" {
		// Skip port validation for them
	} else if c.ListenOn == nil || len(c.ListenOn.String()) == 0 {
		// Listen on anyip, must set PortList
		if c.PortList == nil {
			return nil, errors.New("Listen on AnyIP but no Port(s) set in InboundDetour.")
		}
		receiverSettings.PortList = c.PortList.Build()
	} else {
		// Listen on specific IP or Unix Domain Socket
		receiverSettings.Listen = c.ListenOn.Build()
		listenDS := c.ListenOn.Family().IsDomain() && (filepath.IsAbs(c.ListenOn.Domain()) || c.ListenOn.Domain()[0] == '@')
		listenIP := c.ListenOn.Family().IsIP() || (c.ListenOn.Family().IsDomain() && c.ListenOn.Domain() == "localhost")
		if listenIP {
			// Listen on specific IP, must set PortList
			if c.PortList == nil {
				return nil, errors.New("Listen on specific ip without port in InboundDetour.")
			}
			// Listen on IP:Port
			receiverSettings.PortList = c.PortList.Build()
		} else if listenDS {
			if c.PortList != nil {
				// Listen on Unix Domain Socket, PortList should be nil
				receiverSettings.PortList = nil
			}
		} else {
			return nil, errors.New("unable to listen on domain address: ", c.ListenOn.Domain())
		}
	}

	if c.StreamSetting != nil {
		ss, err := c.StreamSetting.Build()
		if err != nil {
			return nil, err
		}
		receiverSettings.StreamSettings = ss
		if strings.Contains(ss.SecurityType, "reality") && c.StreamSetting.REALITYSettings.Dest == nil {
			switch strings.ToLower(c.Protocol) {
			case "tun", "ebpf", "wireguard": // these do not listen through the transport
			default:
				// These are the settings of a client, a listener would panic on them.
				return nil, errors.New(`REALITY: an inbound needs a "target" in "realitySettings"`)
			}
		}
		if strings.Contains(ss.SecurityType, "reality") && (receiverSettings.PortList == nil ||
			len(receiverSettings.PortList.Ports()) != 1 || receiverSettings.PortList.Ports()[0] != 443) {
			errors.LogWarning(context.Background(), `REALITY: Listening on non-443 ports will increase the likelihood of your server's IP being blocked by the GFW`)
		}
	}
	if c.SniffingConfig != nil {
		s, err := c.SniffingConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build sniffing config").Base(err)
		}
		receiverSettings.SniffingSettings = s
	}

	settings := []byte("{}")
	if c.Settings != nil {
		settings = ([]byte)(*c.Settings)
	}
	rawConfig, err := inboundConfigLoader.LoadWithID(settings, c.Protocol)
	if err != nil {
		return nil, errors.New("failed to load inbound detour config for protocol ", c.Protocol).Base(err)
	}
	if dokodemoConfig, ok := rawConfig.(*DokodemoConfig); ok {
		receiverSettings.ReceiveOriginalDestination = dokodemoConfig.FollowRedirect
	}
	ts, err := rawConfig.(Buildable).Build()
	if err != nil {
		return nil, errors.New("failed to build inbound handler for protocol ", c.Protocol).Base(err)
	}
	if _, ok := ts.(*masque.ServerConfig); !ok && receiverSettings.StreamSettings != nil && receiverSettings.StreamSettings.ProtocolName == "masque" {
		return nil, errors.New("the masque transport can only be used by the masque inbound")
	}
	if err := validateXDrive(ts, receiverSettings.StreamSettings, receiverSettings.PortList); err != nil {
		return nil, err
	}

	return &configpb.InboundHandlerConfig{
		Tag:              c.Tag,
		ReceiverSettings: serial.ToTypedMessage(receiverSettings),
		ProxySettings:    serial.ToTypedMessage(ts),
	}, nil
}

type OutboundDetourConfig struct {
	// Source names the config file the outbound was read from, for messages.
	Source         string           `json:"-"`
	Protocol       string           `json:"protocol"`
	SendThrough    *string          `json:"sendThrough"`
	Tag            string           `json:"tag"`
	Settings       *json.RawMessage `json:"settings"`
	StreamSetting  *StreamConfig    `json:"streamSettings"`
	ProxySettings  *json.RawMessage `json:"proxySettings"`
	LegacyMux      json.RawMessage  `json:"mux,omitempty"`
	TargetStrategy string           `json:"targetStrategy"`
}

func requiresTransportSecurity(address *Address) bool {
	if address == nil || address.Address == nil {
		return true
	}
	if address.Family().IsIP() {
		ip := address.IP()
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	domain := strings.TrimSuffix(strings.ToLower(address.Domain()), ".")
	return !geodata.GetPrivateDomainMatcher().MatchAny(domain)
}

func validateOutboundTransportSecurity(rawConfig interface{}, senderSettings *proxyman.SenderConfig) error {
	if senderSettings.StreamSettings != nil && senderSettings.StreamSettings.GetSecurityType() != "" {
		return nil
	}

	if vlessCfg, ok := rawConfig.(*VLessOutboundConfig); ok {
		if vlessCfg.Encryption != "" && vlessCfg.Encryption != "none" {
			return nil
		}
		if requiresTransportSecurity(&vlessCfg.Address) {
			return errors.New("vless without TLS or other encryption is prohibited unless the server address is a private IP or domain")
		}
	}

	if tjCfg, ok := rawConfig.(*TrojanClientConfig); ok {
		if requiresTransportSecurity(&tjCfg.Address) {
			return errors.New("trojan without TLS is prohibited unless the server address is a private IP or domain")
		}
	}

	return nil
}

// validateXDrive allows only encrypted VLESS on xdrive, with native multiplex on every client connection.
func validateXDrive(ts proto.Message, ss *internet.StreamConfig, pl *net.PortList) error {
	if ss == nil || ss.ProtocolName != "xdrive" {
		return nil
	}
	switch c := ts.(type) {
	case *outbound.Config:
		a, err := c.Vnext.User.Account.GetInstance()
		if err != nil {
			return err
		}
		account := a.(*vless.Account)
		if account.Flow != "" {
			return errors.New(`the xdrive transport doesn't support VLESS "flow"`)
		}
		if account.Encryption == "none" {
			return errors.New(`the xdrive transport needs VLESS "encryption", run "xray vlessenc" to get one`)
		}
		// Reverse opens its own multiplexed connection.
		if account.Reverse == nil {
			if c.Multiplex == nil {
				c.Multiplex = &vless.Multiplex{MaxInnerConns: 128}
			}
			if c.Multiplex.XudpProxyUDP443 == "skip" {
				return errors.New(`the xdrive transport does not support "xudpProxyUDP443":"skip"`)
			}
		}
		if account.Testpre != 0 {
			return errors.New(`the xdrive transport doesn't support VLESS "testpre"`)
		}
	case *inbound.Config:
		if c.Decryption == "none" {
			return errors.New(`the xdrive transport needs VLESS "decryption", run "xray vlessenc" to get one`)
		}
		for _, user := range c.Users {
			a, err := user.Account.GetInstance()
			if err != nil {
				return err
			}
			if a.(*vless.Account).Flow != "" {
				return errors.New(`the xdrive transport doesn't support VLESS "flow"`)
			}
		}
		// every port gets its own listener on the same folder, and each of them accepts the same session
		if pl != nil && len(pl.Ports()) != 1 {
			return errors.New("the xdrive transport can only listen on one port")
		}
	default:
		return errors.New("the xdrive transport can only be used by VLESS")
	}
	return nil
}

// Build implements Buildable.
func (c *OutboundDetourConfig) Build() (*configpb.OutboundHandlerConfig, error) {
	if c.ProxySettings != nil {
		return nil, errors.PrintRemovedFeatureError(`outbound "proxySettings"`, `"streamSettings.sockopt.dialerProxy"`)
	}

	senderSettings := &proxyman.SenderConfig{}
	switch strings.ToLower(c.TargetStrategy) {
	case "asis", "":
		senderSettings.TargetStrategy = internet.DomainStrategy_AS_IS
	case "useip":
		senderSettings.TargetStrategy = internet.DomainStrategy_USE_IP
	case "useipv4":
		senderSettings.TargetStrategy = internet.DomainStrategy_USE_IP4
	case "useipv6":
		senderSettings.TargetStrategy = internet.DomainStrategy_USE_IP6
	case "useipv4v6":
		senderSettings.TargetStrategy = internet.DomainStrategy_USE_IP46
	case "useipv6v4":
		senderSettings.TargetStrategy = internet.DomainStrategy_USE_IP64
	case "forceip":
		senderSettings.TargetStrategy = internet.DomainStrategy_FORCE_IP
	case "forceipv4":
		senderSettings.TargetStrategy = internet.DomainStrategy_FORCE_IP4
	case "forceipv6":
		senderSettings.TargetStrategy = internet.DomainStrategy_FORCE_IP6
	case "forceipv4v6":
		senderSettings.TargetStrategy = internet.DomainStrategy_FORCE_IP46
	case "forceipv6v4":
		senderSettings.TargetStrategy = internet.DomainStrategy_FORCE_IP64
	default:
		return nil, errors.New("unsupported target domain strategy: ", c.TargetStrategy)
	}

	if c.SendThrough != nil {
		address := ParseSendThough(c.SendThrough)
		// Check if CIDR exists
		if strings.Contains(*c.SendThrough, "/") {
			senderSettings.ViaCidr = strings.Split(*c.SendThrough, "/")[1]
		} else {
			if address.Family().IsDomain() {
				domain := address.Address.Domain()
				if domain != "origin" && domain != "srcip" {
					return nil, errors.New("unable to send through: " + address.String())
				}
			}
		}
		senderSettings.Via = address.Build()
	}

	if c.StreamSetting != nil {
		ss, err := c.StreamSetting.Build()
		if err != nil {
			return nil, errors.New("failed to build stream settings for outbound detour").Base(err)
		}
		senderSettings.StreamSettings = ss
	}

	settings := []byte("{}")
	if c.Settings != nil {
		settings = ([]byte)(*c.Settings)
	}
	rawConfig, err := outboundConfigLoader.LoadWithID(settings, c.Protocol)
	if err != nil {
		return nil, errors.New("failed to load outbound detour config for protocol ", c.Protocol).Base(err)
	}
	if c.LegacyMux != nil {
		errors.LogWarning(context.Background(), `The legacy "mux" setting is ignored. To enable Multiplex for VLESS or VMess outbounds, use "settings.multiplex". If Multiplex is disabled, Xray will use ordinary outbound connections.`)
	}
	ts, err := rawConfig.(Buildable).Build()
	if err != nil {
		return nil, errors.New("failed to build outbound handler for protocol ", c.Protocol).Base(err)
	}

	if senderSettings.StreamSettings != nil && senderSettings.StreamSettings.ProtocolName == "xhttp" {
		if v, ok := ts.(*outbound.Config); ok && v.Multiplex != nil && v.Multiplex.MaxInnerConns != 0 {
			errors.LogWarning(context.Background(), `ATTENTION: Using VLESS Multiplex over XHTTP XMUX`)
		}
	}
	if err := validateXDrive(ts, senderSettings.StreamSettings, nil); err != nil {
		return nil, err
	}
	if err := validateOutboundTransportSecurity(rawConfig, senderSettings); err != nil {
		return nil, err
	}

	if _, ok := ts.(*masque.ClientConfig); !ok && senderSettings.StreamSettings != nil && senderSettings.StreamSettings.ProtocolName == "masque" {
		return nil, errors.New("the masque transport can only be used by the masque outbound")
	}

	if _, ok := rawConfig.(*BlackholeConfig); ok {
		// The legacy blackhole outbound never used its transport settings.
		senderSettings.StreamSettings = nil
	} else if fc, ok := ts.(*freedom.Config); ok {
		if legacy := rawConfig.(*FreedomConfig); legacy.ProxyProtocol > 0 && legacy.ProxyProtocol <= 2 {
			if senderSettings.StreamSettings == nil {
				senderSettings.StreamSettings = &internet.StreamConfig{}
			}
			addProxyProtocolMask(senderSettings.StreamSettings, legacy.ProxyProtocol)
		}
		if senderSettings.StreamSettings != nil &&
			senderSettings.StreamSettings.SocketSettings != nil &&
			senderSettings.StreamSettings.SocketSettings.AddressPortStrategy != internet.AddressPortStrategy_None {
			return nil, errors.New(`freedom outbound does not support "sockopt.addressPortStrategy"`)
		}

		var strategy internet.DomainStrategy
		if strategy = senderSettings.TargetStrategy; strategy != internet.DomainStrategy_AS_IS {
			errors.LogWarning(context.Background(), `The "outbound.targetStrategy" setting is not supported directly by freedom and has been automatically migrated to "sockopt.domainStrategy" with no behavior change.`)
			senderSettings.TargetStrategy = internet.DomainStrategy_AS_IS
		} else if strategy = fc.DomainStrategy; strategy != internet.DomainStrategy_AS_IS {
			errors.LogWarning(context.Background(), `The "freedom.domainStrategy" setting is deprecated and will be removed. For compatibility, its value has been automatically migrated to "sockopt.domainStrategy". Please update your config before removal.`)
		}
		if strategy != internet.DomainStrategy_AS_IS {
			if senderSettings.StreamSettings == nil {
				senderSettings.StreamSettings = &internet.StreamConfig{}
			}
			if senderSettings.StreamSettings.SocketSettings == nil {
				senderSettings.StreamSettings.SocketSettings = &internet.SocketConfig{}
			}
			senderSettings.StreamSettings.SocketSettings.DomainStrategy = strategy
		}
	}

	return &configpb.OutboundHandlerConfig{
		SenderSettings: serial.ToTypedMessage(senderSettings),
		Tag:            c.Tag,
		ProxySettings:  serial.ToTypedMessage(ts),
	}, nil
}

type StatsConfig struct{}

// Build implements Buildable.
func (c *StatsConfig) Build() (*stats.Config, error) {
	return &stats.Config{}, nil
}

type EnvConfig map[string]string

func (c EnvConfig) Override(o EnvConfig) {
	for key, value := range o {
		c[key] = value
	}
}

type Config struct {
	// Deprecated: Global transport config is no longer used
	// left for returning error
	Transport map[string]json.RawMessage `json:"transport"`

	Env              EnvConfig               `json:"env"`
	LogConfig        *LogConfig              `json:"log"`
	RouterConfig     *RouterConfig           `json:"routing"`
	DNSConfig        *DNSConfig              `json:"dns"`
	InboundConfigs   []InboundDetourConfig   `json:"inbounds"`
	OutboundConfigs  []OutboundDetourConfig  `json:"outbounds"`
	Policy           *PolicyConfig           `json:"policy"`
	API              *APIConfig              `json:"api"`
	Metrics          *MetricsConfig          `json:"metrics"`
	Stats            *StatsConfig            `json:"stats"`
	Reverse          *json.RawMessage        `json:"reverse"`
	FakeDNS          *FakeDNSConfig          `json:"fakeDns"`
	Observatory      *ObservatoryConfig      `json:"observatory"`
	BurstObservatory *BurstObservatoryConfig `json:"burstObservatory"`
	Version          *VersionConfig          `json:"version"`
	Geodata          *GeodataConfig          `json:"geodata"`
}

// mergeStrategy is how one config file merges into the files before it.
type mergeStrategy struct {
	// appendOutbounds puts the outbounds the file adds after the existing
	// ones; otherwise they go before them, in file order, and the first one
	// becomes the default outbound.
	appendOutbounds bool
}

// mergeStrategyFor returns the strategy of the file named fn. A name that
// contains "tail", in any case and anywhere in the path, appends outbounds:
// a long-standing convention that decides the default outbound.
func mergeStrategyFor(fn string) mergeStrategy {
	return mergeStrategy{appendOutbounds: strings.Contains(strings.ToLower(fn), "tail")}
}

// firstTagIndex maps each tag, the empty one included, to the index of its
// first occurrence, which is the entry a later file with the tag replaces.
func firstTagIndex[T any](items []T, tag func(*T) string) map[string]int {
	index := make(map[string]int, len(items))
	for i := range items {
		if _, seen := index[tag(&items[i])]; !seen {
			index[tag(&items[i])] = i
		}
	}
	return index
}

// Override method accepts another Config overrides the current attribute
func (c *Config) Override(o *Config, fn string) {
	// only process the non-deprecated members

	if o.LogConfig != nil {
		c.LogConfig = o.LogConfig
	}
	if o.RouterConfig != nil {
		c.RouterConfig = o.RouterConfig
	}
	if o.DNSConfig != nil {
		c.DNSConfig = o.DNSConfig
	}
	if o.Transport != nil {
		c.Transport = o.Transport
	}
	if o.Env != nil {
		if c.Env == nil {
			c.Env = EnvConfig{}
		}
		c.Env.Override(o.Env)
	}
	if o.Policy != nil {
		c.Policy = o.Policy
	}
	if o.API != nil {
		c.API = o.API
	}
	if o.Metrics != nil {
		c.Metrics = o.Metrics
	}
	if o.Stats != nil {
		c.Stats = o.Stats
	}
	if o.Reverse != nil {
		c.Reverse = o.Reverse
	}

	if o.FakeDNS != nil {
		c.FakeDNS = o.FakeDNS
	}

	if o.Observatory != nil {
		c.Observatory = o.Observatory
	}

	if o.BurstObservatory != nil {
		c.BurstObservatory = o.BurstObservatory
	}

	if o.Version != nil {
		c.Version = o.Version
	}

	if o.Geodata != nil {
		c.Geodata = o.Geodata
	}

	c.mergeInbounds(o.InboundConfigs, fn)
	c.mergeOutbounds(o.OutboundConfigs, fn, mergeStrategyFor(fn))
}

// mergeInbounds replaces the first inbound with each tag the file has, and
// appends the others. An inbound appended earlier in the same file can be
// replaced by a later one with its tag.
func (c *Config) mergeInbounds(inbounds []InboundDetourConfig, fn string) {
	if len(inbounds) == 0 {
		return
	}
	index := firstTagIndex(c.InboundConfigs, func(ib *InboundDetourConfig) string { return ib.Tag })
	for _, ib := range inbounds {
		if idx, ok := index[ib.Tag]; ok {
			c.InboundConfigs[idx] = ib
			errors.LogInfo(context.Background(), "[", fn, "] updated inbound with tag: ", ib.Tag)
			continue
		}
		index[ib.Tag] = len(c.InboundConfigs)
		c.InboundConfigs = append(c.InboundConfigs, ib)
		errors.LogInfo(context.Background(), "[", fn, "] appended inbound with tag: ", ib.Tag)
	}
}

// mergeOutbounds replaces the first outbound with each tag the file has, and
// adds the others where the strategy says. Appended outbounds can be replaced
// by a later one in the same file; prepended ones cannot, and all go first.
func (c *Config) mergeOutbounds(outbounds []OutboundDetourConfig, fn string, strategy mergeStrategy) {
	if len(outbounds) == 0 {
		return
	}
	index := firstTagIndex(c.OutboundConfigs, func(ob *OutboundDetourConfig) string { return ob.Tag })
	var prepends []OutboundDetourConfig
	for _, ob := range outbounds {
		switch idx, ok := index[ob.Tag]; {
		case ok:
			c.OutboundConfigs[idx] = ob
			errors.LogInfo(context.Background(), "[", fn, "] updated outbound with tag: ", ob.Tag)
		case strategy.appendOutbounds:
			index[ob.Tag] = len(c.OutboundConfigs)
			c.OutboundConfigs = append(c.OutboundConfigs, ob)
			errors.LogInfo(context.Background(), "[", fn, "] appended outbound with tag: ", ob.Tag)
		default:
			prepends = append(prepends, ob)
			errors.LogInfo(context.Background(), "[", fn, "] prepend outbound with tag: ", ob.Tag)
		}
	}
	if len(prepends) > 0 {
		c.OutboundConfigs = append(prepends, c.OutboundConfigs...)
	}
}

// detourContext names an inbound or outbound in an error: its place in the
// merged config, its tag, and the file it came from.
func detourContext(kind string, i int, tag, source string) string {
	s := kind + "[" + strconv.Itoa(i) + "]"
	if tag != "" {
		s += " (tag " + strconv.Quote(tag) + ")"
	}
	if source != "" {
		s += " from " + source
	}
	return s
}

// Build implements Buildable. The "env" settings, and any other environment
// variable a setting sets, apply to the process only while building, as
// settings read them: the environment is put back as it was afterwards,
// whether the build succeeds or fails. The variables building set are
// recorded in the built config's Env, which core.New applies to the process
// for as long as the instance exists.
func (c *Config) Build() (*configpb.Config, error) {
	saved := snapshotEnv()
	config, err := c.build()
	if err == nil {
		config.Env = saved.changes()
	}
	if restoreErr := saved.restore(); restoreErr != nil {
		return nil, errors.Combine(err, errors.New("failed to restore the environment").Base(restoreErr))
	}
	return config, err
}

// envSnapshot is the process environment at one time.
type envSnapshot map[string]string

func snapshotEnv() envSnapshot {
	env := make(envSnapshot)
	for _, kv := range os.Environ() {
		key, value, _ := strings.Cut(kv, "=")
		// Windows keeps per-drive directories in variables named "=C:" and
		// alike, which Setenv cannot set: they are not ours to restore.
		if key != "" {
			env[key] = value
		}
	}
	return env
}

// changes returns the variables set since the snapshot, with their values,
// or nil when there are none.
func (s envSnapshot) changes() map[string]string {
	var changed map[string]string
	for key, value := range snapshotEnv() {
		if old, existed := s[key]; !existed || old != value {
			if changed == nil {
				changed = make(map[string]string)
			}
			changed[key] = value
		}
	}
	return changed
}

// restore sets every variable back to its value in the snapshot: one that did
// not exist is unset, and one that existed empty is set empty again.
func (s envSnapshot) restore() error {
	var errs []error
	for key := range snapshotEnv() {
		if _, existed := s[key]; !existed {
			errs = append(errs, os.Unsetenv(key))
		}
	}
	for key, value := range s {
		if current, ok := os.LookupEnv(key); !ok || current != value {
			errs = append(errs, os.Setenv(key, value))
		}
	}
	return errors.Combine(errs...)
}

func (c *Config) build() (*configpb.Config, error) {
	for key, value := range c.Env {
		if err := os.Setenv(key, value); err != nil {
			return nil, errors.New("failed to apply environment configuration").Base(err)
		}
	}

	if err := PostProcessConfigureFile(c); err != nil {
		return nil, errors.New("failed to post-process configuration file").Base(err)
	}

	config := &configpb.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
	}

	if c.API != nil {
		apiConf, err := c.API.Build()
		if err != nil {
			return nil, errors.New("failed to build API configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(apiConf))
	}
	if c.Metrics != nil {
		metricsConf, err := c.Metrics.Build()
		if err != nil {
			return nil, errors.New("failed to build metrics configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(metricsConf))
	}
	if c.Stats != nil {
		statsConf, err := c.Stats.Build()
		if err != nil {
			return nil, errors.New("failed to build stats configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(statsConf))
	}

	var logConfMsg *serial.TypedMessage
	if c.LogConfig != nil {
		logConf, err := c.LogConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build log configuration").Base(err)
		}
		logConfMsg = serial.ToTypedMessage(logConf)
	} else {
		logConfMsg = serial.ToTypedMessage(DefaultLogConfig())
	}
	// let logger module be the first App to start,
	// so that other modules could print log during initiating
	config.App = append([]*serial.TypedMessage{logConfMsg}, config.App...)

	if c.RouterConfig != nil {
		routerConfig, err := c.RouterConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build routing configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(routerConfig))
	}

	if c.DNSConfig != nil {
		if err := checkTailscaleNameServers(c.DNSConfig, c.OutboundConfigs); err != nil {
			return nil, err
		}
		dnsApp, err := c.DNSConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build DNS configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(dnsApp))
	}

	if c.Policy != nil {
		pc, err := c.Policy.Build()
		if err != nil {
			return nil, errors.New("failed to build policy configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(pc))
	}

	if c.Reverse != nil {
		return nil, errors.PrintRemovedFeatureError(`"legacy reverse"`, `"VLESS Reverse Proxy"`)
	}

	if c.FakeDNS != nil {
		r, err := c.FakeDNS.Build()
		if err != nil {
			return nil, errors.New("failed to build fake DNS configuration").Base(err)
		}
		config.App = append([]*serial.TypedMessage{serial.ToTypedMessage(r)}, config.App...)
	}

	if c.Observatory != nil {
		r, err := c.Observatory.Build()
		if err != nil {
			return nil, errors.New("failed to build observatory configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(r))
	}

	if c.BurstObservatory != nil {
		r, err := c.BurstObservatory.Build()
		if err != nil {
			return nil, errors.New("failed to build burst observatory configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(r))
	}

	if c.Version != nil {
		r, err := c.Version.Build()
		if err != nil {
			return nil, errors.New("failed to build version configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(r))
	}

	if c.Geodata != nil {
		r, err := c.Geodata.Build()
		if err != nil {
			return nil, errors.New("failed to build geodata configuration").Base(err)
		}
		config.App = append(config.App, serial.ToTypedMessage(r))
	}

	// Initialize the inbound module last to ensure inbound connections are handled correctly.
	config.App = append(config.App, serial.ToTypedMessage(&proxyman.InboundConfig{}))

	var inbounds []InboundDetourConfig

	if len(c.InboundConfigs) > 0 {
		inbounds = append(inbounds, c.InboundConfigs...)
	}

	if len(c.Transport) > 0 {
		return nil, errors.PrintRemovedFeatureError("Global transport config", "streamSettings in inbounds and outbounds")
	}

	for i, rawInboundConfig := range inbounds {
		ic, err := rawInboundConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build ", detourContext("inbounds", i, rawInboundConfig.Tag, rawInboundConfig.Source)).Base(err)
		}
		config.Inbound = append(config.Inbound, ic)
	}

	var outbounds []OutboundDetourConfig

	if len(c.OutboundConfigs) > 0 {
		outbounds = append(outbounds, c.OutboundConfigs...)
	}

	for i, rawOutboundConfig := range outbounds {
		oc, err := rawOutboundConfig.Build()
		if err != nil {
			return nil, errors.New("failed to build ", detourContext("outbounds", i, rawOutboundConfig.Tag, rawOutboundConfig.Source)).Base(err)
		}
		config.Outbound = append(config.Outbound, oc)
	}

	return config, nil
}

// Convert string to Address.
func ParseSendThough(Addr *string) *Address {
	var addr Address
	addr.Address = net.ParseAddress(strings.Split(*Addr, "/")[0])
	return &addr
}

// checkTailscaleNameServers checks that every "tailscale://<tag>" name server
// names a tailscale outbound, so that a mistyped tag fails the configuration
// rather than every query that reaches the server.
func checkTailscaleNameServers(d *DNSConfig, outbounds []OutboundDetourConfig) error {
	for _, ns := range d.Servers {
		if ns == nil || ns.Address == nil || ns.Address.Address == nil || !ns.Address.Family().IsDomain() {
			continue
		}
		address := ns.Address.Domain()
		scheme, tag, ok := strings.Cut(address, "://")
		if !ok || !strings.EqualFold(scheme, "tailscale") || tag == "" {
			continue
		}
		found := false
		for _, ob := range outbounds {
			if ob.Tag != tag {
				continue
			}
			if !strings.EqualFold(ob.Protocol, "tailscale") {
				return errors.New("DNS server ", address, ": outbound ", tag, " is a ", ob.Protocol, " outbound, not a tailscale one")
			}
			found = true
		}
		if !found {
			return errors.New("DNS server ", address, ": no tailscale outbound is tagged ", tag)
		}
	}
	return nil
}
