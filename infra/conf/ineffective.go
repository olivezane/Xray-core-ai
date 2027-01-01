package conf

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless"
)

// ConfigFile is the content of a config file, as JSON.
type ConfigFile struct {
	Name string
	Data []byte
}

// IneffectiveField is a field of a config file that Xray knows, but that has
// no effect where it is or with the other settings.
type IneffectiveField struct {
	File   string
	Path   string
	Reason string
}

// IneffectiveFields returns the fields of files that have no effect, such as an
// inbound-only setting in an outbound. merged is the config that files make up.
// It must not be built yet, since building changes it.
//
// A field with the value it has by default is never returned, and neither is
// one whose effect depends on something the config does not tell.
func IneffectiveFields(files []ConfigFile, merged *Config) []IneffectiveField {
	lastWith := make(map[string]int)
	for i, file := range files {
		for name, value := range parseFields(file.Data) {
			if string(value) != "null" {
				lastWith[name] = i
			}
		}
	}
	tags := tagsOf(merged)

	var found []IneffectiveField
	for i, file := range files {
		c := &usageChecker{
			tags:    tags,
			reasons: make(map[string]string),
			report: func(path, reason string) {
				found = append(found, IneffectiveField{File: file.Name, Path: path, Reason: reason})
			},
			sectionInUse: func(name string) bool { return lastWith[strings.ToLower(name)] == i },
			inboundInUse: func(tag string) bool {
				return slices.ContainsFunc(merged.InboundConfigs, func(ib InboundDetourConfig) bool {
					return ib.Source == file.Name && ib.Tag == tag
				})
			},
			outboundInUse: func(tag string) bool {
				return slices.ContainsFunc(merged.OutboundConfigs, func(ob OutboundDetourConfig) bool {
					return ob.Source == file.Name && ob.Tag == tag
				})
			},
		}
		c.walk(file.Data, reflect.TypeFor[Config](), "")
	}
	return found
}

// endpoint is what the settings of a transport are for.
type endpoint int

const (
	listener endpoint = iota + 1
	dialer
)

// usedOnlyBy has the settings that one kind of endpoint reads and the other
// ignores, on every platform.
var usedOnlyBy = map[rawField]endpoint{
	{reflect.TypeFor[TLSConfig](), "rejectUnknownSni"}:     listener,
	{reflect.TypeFor[TLSConfig](), "echServerKeys"}:        listener,
	{reflect.TypeFor[TLSConfig](), "serverName"}:           dialer,
	{reflect.TypeFor[TLSConfig](), "disableSystemRoot"}:    dialer,
	{reflect.TypeFor[TLSConfig](), "useSystemCA"}:          dialer,
	{reflect.TypeFor[TLSConfig](), "fingerprint"}:          dialer,
	{reflect.TypeFor[TLSConfig](), "pinnedPeerCertSha256"}: dialer,
	{reflect.TypeFor[TLSConfig](), "verifyPeerCertByName"}: dialer,
	{reflect.TypeFor[TLSConfig](), "echConfigList"}:        dialer,
	{reflect.TypeFor[TLSConfig](), "echSockopt"}:           dialer,

	// A dialer takes its certificates as CAs, and never presents one.
	{reflect.TypeFor[TLSCertConfig](), "key"}:          listener,
	{reflect.TypeFor[TLSCertConfig](), "keyFile"}:      listener,
	{reflect.TypeFor[TLSCertConfig](), "ocspStapling"}: listener,
	{reflect.TypeFor[TLSCertConfig](), "buildChain"}:   listener,

	{reflect.TypeFor[REALITYConfig](), "target"}:                listener,
	{reflect.TypeFor[REALITYConfig](), "dest"}:                  listener,
	{reflect.TypeFor[REALITYConfig](), "type"}:                  listener,
	{reflect.TypeFor[REALITYConfig](), "xver"}:                  listener,
	{reflect.TypeFor[REALITYConfig](), "serverNames"}:           listener,
	{reflect.TypeFor[REALITYConfig](), "privateKey"}:            listener,
	{reflect.TypeFor[REALITYConfig](), "minClientVer"}:          listener,
	{reflect.TypeFor[REALITYConfig](), "maxClientVer"}:          listener,
	{reflect.TypeFor[REALITYConfig](), "maxTimeDiff"}:           listener,
	{reflect.TypeFor[REALITYConfig](), "shortIds"}:              listener,
	{reflect.TypeFor[REALITYConfig](), "mldsa65Seed"}:           listener,
	{reflect.TypeFor[REALITYConfig](), "limitFallbackUpload"}:   listener,
	{reflect.TypeFor[REALITYConfig](), "limitFallbackDownload"}: listener,
	{reflect.TypeFor[REALITYConfig](), "fingerprint"}:           dialer,
	{reflect.TypeFor[REALITYConfig](), "serverName"}:            dialer,
	{reflect.TypeFor[REALITYConfig](), "password"}:              dialer,
	{reflect.TypeFor[REALITYConfig](), "publicKey"}:             dialer,
	{reflect.TypeFor[REALITYConfig](), "shortId"}:               dialer,
	{reflect.TypeFor[REALITYConfig](), "mldsa65Verify"}:         dialer,
	{reflect.TypeFor[REALITYConfig](), "spiderX"}:               dialer,

	// Not "interface" and "tproxy": whether both read them depends on the OS.
	{reflect.TypeFor[SocketConfig](), "acceptProxyProtocol"}:  listener,
	{reflect.TypeFor[SocketConfig](), "trustedXForwardedFor"}: listener,
	{reflect.TypeFor[SocketConfig](), "v6only"}:               listener,
	{reflect.TypeFor[SocketConfig](), "dialerProxy"}:          dialer,
	{reflect.TypeFor[SocketConfig](), "domainStrategy"}:       dialer,
	{reflect.TypeFor[SocketConfig](), "addressPortStrategy"}:  dialer,
	{reflect.TypeFor[SocketConfig](), "happyEyeballs"}:        dialer,
	{reflect.TypeFor[SocketConfig](), "penetrate"}:            dialer,

	{reflect.TypeFor[TCPConfig](), "acceptProxyProtocol"}:         listener,
	{reflect.TypeFor[WebSocketConfig](), "acceptProxyProtocol"}:   listener,
	{reflect.TypeFor[HttpUpgradeConfig](), "acceptProxyProtocol"}: listener,
	{reflect.TypeFor[HttpUpgradeConfig](), "headers"}:             dialer,

	{reflect.TypeFor[GRPCConfig](), "authority"}:             dialer,
	{reflect.TypeFor[GRPCConfig](), "multiMode"}:             dialer,
	{reflect.TypeFor[GRPCConfig](), "permit_without_stream"}: dialer,
	{reflect.TypeFor[GRPCConfig](), "initial_windows_size"}:  dialer,
	{reflect.TypeFor[GRPCConfig](), "user_agent"}:            dialer,

	{reflect.TypeFor[SplitHTTPConfig](), "noSSEHeader"}:          listener,
	{reflect.TypeFor[SplitHTTPConfig](), "scMaxBufferedPosts"}:   listener,
	{reflect.TypeFor[SplitHTTPConfig](), "scStreamUpServerSecs"}: listener,
	{reflect.TypeFor[SplitHTTPConfig](), "serverMaxHeaderBytes"}: listener,
	{reflect.TypeFor[SplitHTTPConfig](), "headers"}:              dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "uplinkHTTPMethod"}:     dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "uplinkChunkSize"}:      dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "sessionIDTable"}:       dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "sessionIDLength"}:      dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "noGRPCHeader"}:         dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "scMinPostsIntervalMs"}: dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "xmux"}:                 dialer,
	{reflect.TypeFor[SplitHTTPConfig](), "downloadSettings"}:     dialer,

	{reflect.TypeFor[HysteriaConfig](), "udpIdleTimeout"}: listener,
	{reflect.TypeFor[HysteriaConfig](), "masquerade"}:     listener,

	{reflect.TypeFor[MasqueConfig](), "host"}:    dialer,
	{reflect.TypeFor[MasqueConfig](), "user"}:    dialer,
	{reflect.TypeFor[MasqueConfig](), "pass"}:    dialer,
	{reflect.TypeFor[MasqueConfig](), "headers"}: dialer,
	{reflect.TypeFor[MasqueConfig](), "warp"}:    dialer,
	{reflect.TypeFor[MasqueConfig](), "xmux"}:    dialer,

	{reflect.TypeFor[QuicParamsConfig](), "disableStatelessReset"}: listener,
	{reflect.TypeFor[QuicParamsConfig](), "disableChromeParrot"}:   dialer,

	{reflect.TypeFor[VMessAccount](), "security"}:        dialer,
	{reflect.TypeFor[vless.Account](), "testpre"}:        dialer,
	{reflect.TypeFor[WireGuardConfig](), "noKernelTun"}:  dialer,
	{reflect.TypeFor[WireGuardConfig](), "reserved"}:     dialer,
	{reflect.TypeFor[WireGuardConfig](), "remoteDNS"}:    dialer,
	{reflect.TypeFor[WireGuardPeerConfig](), "endpoint"}: dialer,
	{reflect.TypeFor[WireGuardPeerConfig](), "level"}:    listener,
	{reflect.TypeFor[WireGuardPeerConfig](), "email"}:    listener,
}

// overriddenBy has the fields that another one of the same object replaces.
var overriddenBy = map[rawField]string{
	{reflect.TypeFor[StreamConfig](), "network"}:           "method",
	{reflect.TypeFor[StreamConfig](), "tcpSettings"}:       "rawSettings",
	{reflect.TypeFor[StreamConfig](), "splithttpSettings"}: "xhttpSettings",
	{reflect.TypeFor[REALITYConfig](), "dest"}:             "target",
	{reflect.TypeFor[REALITYConfig](), "publicKey"}:        "password",
	{reflect.TypeFor[VLessInboundConfig](), "users"}:       "clients",
	{reflect.TypeFor[VMessInboundConfig](), "users"}:       "clients",
	{reflect.TypeFor[TrojanServerConfig](), "users"}:       "clients",
	{reflect.TypeFor[ShadowsocksServerConfig](), "users"}:  "clients",
	{reflect.TypeFor[HysteriaServerConfig](), "users"}:     "clients",
	{reflect.TypeFor[MasqueServerConfig](), "users"}:       "clients",
	{reflect.TypeFor[SocksServerConfig](), "users"}:        "accounts",
	{reflect.TypeFor[HTTPServerConfig](), "users"}:         "accounts",
	{reflect.TypeFor[DokodemoConfig](), "allowedNetwork"}:  "network",
	{reflect.TypeFor[DokodemoConfig](), "rewriteAddress"}:  "address",
	{reflect.TypeFor[DokodemoConfig](), "rewritePort"}:     "port",
	{reflect.TypeFor[FreedomConfig](), "finalRules"}:       "firewall",
	{reflect.TypeFor[NameServerConfig](), "expectIPs"}:     "expectedIPs",
	{reflect.TypeFor[routerFieldRule](), "domain"}:         "domains",
	{reflect.TypeFor[routerFieldRule](), "source"}:         "sourceIP",
	{reflect.TypeFor[routerFieldRule](), "balancerTag"}:    "outboundTag",
}

// winsIfSet has the fields in overriddenBy that replace the other one only with
// a value. The rest do so when they are there, even if empty.
var winsIfSet = []string{"password", "outboundTag", "expectedIPs", "port"}

// transportNames maps what "network" can be to the name of the transport, as
// TransportProtocol.Build does.
var transportNames = map[string]string{
	"": "raw", "raw": "raw", "tcp": "raw",
	"xhttp": "xhttp", "splithttp": "xhttp",
	"kcp": "mkcp", "mkcp": "mkcp",
	"grpc": "grpc",
	"ws":   "websocket", "websocket": "websocket",
	"httpupgrade": "httpupgrade",
	"hysteria":    "hysteria",
	"masque":      "masque",
	"xdrive":      "xdrive",
}

// transportOfSettings maps the settings in StreamConfig to their transport.
var transportOfSettings = map[string]string{
	"rawSettings": "raw", "tcpSettings": "raw",
	"xhttpSettings": "xhttp", "splithttpSettings": "xhttp",
	"kcpSettings":         "mkcp",
	"grpcSettings":        "grpc",
	"wsSettings":          "websocket",
	"httpupgradeSettings": "httpupgrade",
	"hysteriaSettings":    "hysteria",
	"masqueSettings":      "masque",
	"xdriveSettings":      "xdrive",
}

// usageChecker reports the fields of a config file that have no effect.
type usageChecker struct {
	endpoint endpoint
	// inbound is whether an endpoint is that of an inbound, which can dial.
	inbound bool
	// tags is nil when tags cannot be checked, replaced is set in an inbound, an
	// outbound or a section that a later file replaces: what it refers to need
	// not exist.
	tags     *configTags
	replaced bool
	report   func(path, reason string)
	// reasons tells why fields further down have no effect, by their path in
	// lower case: names match in any case.
	reasons map[string]string

	sectionInUse  func(name string) bool
	inboundInUse  func(tag string) bool
	outboundInUse func(tag string) bool
}

func (c *usageChecker) walk(raw json.RawMessage, t reflect.Type, path string) {
	walker := fieldWalker{object: c.object, field: c.field}
	walker.walk(raw, []reflect.Type{t}, path)
}

// walkAs walks a value whose settings are for endpoint e.
func (c *usageChecker) walkAs(e endpoint, raw json.RawMessage, t reflect.Type, path string) {
	sub := *c
	sub.endpoint = e
	sub.walk(raw, t, path)
}

// ineffective has the field at path reported when the walk gets to it, unless
// it has its default value. The first reason given for a field is kept.
func (c *usageChecker) ineffective(path, reason string, args ...any) {
	path = strings.ToLower(path)
	if _, found := c.reasons[path]; !found {
		c.reasons[path] = fmt.Sprintf(reason, args...)
	}
}

func (c *usageChecker) field(owners []rawField, path string, value json.RawMessage) bool {
	if len(owners) == 0 || isDefaultValue(owners[0].name, value) {
		return false
	}
	for _, owner := range owners {
		if user := usedOnlyBy[owner]; user != 0 && c.endpoint != 0 && user != c.endpoint {
			switch {
			case user == dialer:
				c.report(path, "only outbounds use it")
			case c.inbound:
				c.report(path, "the xdrive transport does not listen")
			default:
				c.report(path, "only inbounds use it")
			}
			return false
		}
	}
	if reason, found := c.reasons[strings.ToLower(path)]; found {
		c.report(path, reason)
		return false
	}

	switch owners[0] {
	case rawField{reflect.TypeFor[Config](), "inbounds"}:
		sub := *c
		sub.inbound = true
		sub.walkAs(listener, value, reflect.TypeFor[[]InboundDetourConfig](), path)
		return false
	case rawField{reflect.TypeFor[Config](), "outbounds"}:
		c.walkAs(dialer, value, reflect.TypeFor[[]OutboundDetourConfig](), path)
		return false
	case rawField{reflect.TypeFor[InboundDetourConfig](), "streamSettings"}:
		if transportOf(parseFields(value)) == "xdrive" {
			// Both sides connect to a storage.
			c.walkAs(dialer, value, reflect.TypeFor[StreamConfig](), path)
			return false
		}
	}
	if owners[0].owner == reflect.TypeFor[Config]() && !c.sectionInUse(owners[0].name) {
		sub := *c
		sub.replaced = true
		if _, t := jsonField(owners[0].owner, owners[0].name); t != nil {
			sub.walk(value, t, path)
		}
		return false
	}
	return true
}

func (c *usageChecker) object(types []reflect.Type, path string, raw json.RawMessage) {
	fields := parseFields(raw)
	for loser, winner := range overriddenBy {
		if slices.Contains(types, loser.owner) && fields.replaces(winner) && !fields.equal(loser.name, winner) {
			c.ineffective(path+"."+loser.name, "%q replaces it", winner)
		}
	}
	switch types[0] {
	case reflect.TypeFor[InboundDetourConfig]():
		c.checkInbound(fields, path)
	case reflect.TypeFor[OutboundDetourConfig]():
		c.checkOutbound(fields, path)
	case reflect.TypeFor[StreamConfig]():
		c.checkStream(fields, path)
	case reflect.TypeFor[SplitHTTPConfig]():
		c.checkXHTTP(fields, path)
	case reflect.TypeFor[WebSocketConfig]():
		if c.endpoint == listener {
			for name := range fields.object("headers") {
				if name != "host" { // read as "host" of the settings
					c.ineffective(path+".headers."+name, "only outbounds use it")
				}
			}
		}
	case reflect.TypeFor[KCPConfig]():
		for _, name := range []string{"header", "seed"} {
			c.ineffective(path+"."+name, `mKCP no longer has it, use "finalmask.udp"`)
		}
	case reflect.TypeFor[TLSCertConfig]():
		if c.endpoint == listener && fields.string("usage") == "verify" {
			c.report(path+".usage", "only outbounds use certificates to verify")
		}
	case reflect.TypeFor[SocketConfig]():
		if c.endpoint == dialer {
			c.checkOutboundTag(path+".dialerProxy", fields.tag("dialerProxy"), "connections fail")
		}
	case reflect.TypeFor[SocksServerConfig]():
		// Not in any case: the value is compared as it is.
		if !c.replaced && fields.tag("auth") != AuthMethodUserPass {
			for _, name := range []string{"accounts", "users"} {
				c.ineffective(path+"."+name, `"auth" is not %q, so anyone can connect`, AuthMethodUserPass)
			}
		}
	case reflect.TypeFor[RouterConfig]():
		c.checkRules(fields, path)
	case reflect.TypeFor[routerFieldRule]():
		c.checkOutboundTag(path+".outboundTag", fields.tag("outboundTag"), "what the rule matches is dropped")
		c.checkInboundTags(path+".inboundTag", fields["inboundtag"])
	case reflect.TypeFor[BalancingRule]():
		c.checkSelector(path+".selector", fields["selector"])
		c.checkOutboundTag(path+".fallbackTag", fields.tag("fallbackTag"), "there is no fallback")
	case reflect.TypeFor[ObservatoryConfig](), reflect.TypeFor[BurstObservatoryConfig]():
		c.checkSelector(path+".subjectSelector", fields["subjectselector"])
	}
}

func (c *usageChecker) checkInbound(fields jsonFields, path string) {
	c.replaced = !c.inboundInUse(fields.tag("tag"))
	protocol := fields.string("protocol")
	switch protocol {
	case "tun", "ebpf":
		for _, name := range []string{"listen", "port", "streamSettings"} {
			c.ineffective(path+"."+name, "a %s inbound does not listen on a port", protocol)
		}
	}
	c.checkProxyTransport(protocol, fields.object("streamSettings"), path+".streamSettings")
}

func (c *usageChecker) checkOutbound(fields jsonFields, path string) {
	c.replaced = !c.outboundInUse(fields.tag("tag"))
	protocol := fields.string("protocol")
	switch protocol {
	case "block", "blackhole", "loopback", "tailscale":
		c.ineffective(path+".streamSettings", "a %s outbound has no transport", protocol)
	}
	stream := fields.object("streamSettings")
	c.checkProxyTransport(protocol, stream, path+".streamSettings")

	sockopt := stream.object("sockopt")
	happyEyeballs := path + ".streamSettings.sockopt.happyEyeballs"
	hasStrategy := sockopt.isSet("domainStrategy")
	if protocol == "freedom" || protocol == "direct" {
		// These become the domainStrategy of sockopt.
		settings := fields.object("settings")
		hasStrategy = hasStrategy || fields.isSet("targetStrategy") ||
			settings.isSet("targetStrategy") || settings.isSet("domainStrategy")
	}
	switch {
	case sockopt.isSet("dialerProxy"):
		c.ineffective(path+".sendThrough", `the outbound in "dialerProxy" connects instead`)
		c.ineffective(happyEyeballs, `the outbound in "dialerProxy" connects instead`)
	case !hasStrategy:
		c.ineffective(happyEyeballs, `it needs a "domainStrategy" that resolves domains`)
	case !sockopt.object("happyEyeballs").isSet("tryDelayMs"):
		c.ineffective(happyEyeballs, `it needs a "tryDelayMs"`)
	}
}

// checkProxyTransport checks the transport settings that proxies of protocol
// do not use.
func (c *usageChecker) checkProxyTransport(protocol string, stream jsonFields, path string) {
	transport := transportOf(stream)
	switch protocol {
	case "wireguard":
		for name := range stream {
			if name == "sockopt" || name == "finalmask" ||
				((name == "network" || name == "method") && transport == "raw") {
				continue
			}
			c.ineffective(path+"."+name, `wireguard only uses "sockopt" and "finalmask.udp"`)
		}
		for _, name := range []string{"finalmask.tcp", "finalmask.quicParams", "sockopt.acceptProxyProtocol"} {
			c.ineffective(path+"."+name, "wireguard only sends its own UDP packets")
		}
	case "vless", "vmess", "trojan":
		// These carry UDP inside of their stream.
		switch transport {
		case "raw", "websocket", "grpc", "httpupgrade", "xhttp":
			if !runsOnUDP(transport, stream) {
				c.ineffective(path+".finalmask.udp", "%s over %s does not send UDP packets", protocol, transport)
			}
		}
	}
}

func (c *usageChecker) checkStream(fields jsonFields, path string) {
	if transport := transportOf(fields); transport != "" {
		for name, of := range transportOfSettings {
			if of != transport {
				c.ineffective(path+"."+name, "the transport is %s", transport)
			}
		}
		if transport != "xdrive" && !strings.HasSuffix(strings.ToLower(path), ".downloadsettings") {
			for _, name := range []string{"address", "port"} {
				c.ineffective(path+"."+name, `only "downloadSettings" and the xdrive transport use it`)
			}
		}
		onUDP := runsOnUDP(transport, fields)
		if onUDP {
			for _, name := range []string{"finalmask.tcp", "sockopt.acceptProxyProtocol"} {
				c.ineffective(path+"."+name, "%s runs on UDP here", transport)
			}
		}
		switch {
		case transport == "xhttp" && !onUDP, transport == "xdrive" && !onUDP:
			c.ineffective(path+".finalmask.quicParams", `%s only runs on QUIC with TLS and "alpn": ["h3"]`, transport)
		case transport == "raw", transport == "mkcp", transport == "websocket", transport == "grpc", transport == "httpupgrade":
			c.ineffective(path+".finalmask.quicParams", "%s does not run on QUIC", transport)
		}
		switch transport {
		case "raw", "mkcp", "hysteria", "masque":
			c.ineffective(path+".sockopt.trustedXForwardedFor", "%s has no such header", transport)
		}
	}

	security := fields.string("security")
	if security == "" {
		security = "none"
	}
	for name, of := range map[string]string{"tlsSettings": "tls", "realitySettings": "reality"} {
		if security != of {
			c.ineffective(path+"."+name, `"security" is %q`, security)
		}
	}
}

func (c *usageChecker) checkXHTTP(fields jsonFields, path string) {
	if _, found := fields["extra"]; !found || strings.HasSuffix(strings.ToLower(path), ".extra") {
		return
	}
	for name := range fields {
		switch name {
		case "host", "path", "mode", "extra":
			c.ineffective(path+".extra."+name, `it is only read outside of "extra"`)
		default:
			c.ineffective(path+"."+name, `with "extra", only "host", "path" and "mode" are read outside of it`)
		}
	}
	for _, name := range []string{"host", "path", "mode", "extra"} {
		c.ineffective(path+".extra."+name, `it is only read outside of "extra"`)
	}
}

// checkRules looks for rules after one that matches every connection.
func (c *usageChecker) checkRules(fields jsonFields, path string) {
	var rules []json.RawMessage
	if json.Unmarshal(fields["rules"], &rules) != nil {
		return
	}
	for i := range len(rules) - 1 {
		if matchesAll(parseFields(rules[i])) {
			c.report(fmt.Sprintf("%s.rules[%d]", path, i+1),
				fmt.Sprintf("rules[%d] matches everything, so no rule after it is used", i))
			return
		}
	}
}

func matchesAll(rule jsonFields) bool {
	var networks NetworkList
	if json.Unmarshal(rule["network"], &networks) != nil {
		return false
	}
	built := networks.Build()
	if !slices.Contains(built, net.Network_TCP) || !slices.Contains(built, net.Network_UDP) {
		return false
	}
	for name := range rule {
		switch name {
		case "type", "ruletag", "outboundtag", "balancertag", "network", "webhook":
		default:
			if _, t := jsonField(reflect.TypeFor[routerFieldRule](), name); t != nil && !isEmptyValue(rule[name]) {
				return false
			}
		}
	}
	return true
}

func (c *usageChecker) checksTags() bool {
	return c.tags != nil && !c.replaced
}

func (c *usageChecker) checkOutboundTag(path, tag, effect string) {
	if c.checksTags() && tag != "" && !slices.Contains(c.tags.outbounds, tag) {
		c.ineffective(path, "no outbound has the tag %q, so %s", tag, effect)
	}
}

func (c *usageChecker) checkSelector(path string, raw json.RawMessage) {
	var selectors StringList
	if !c.checksTags() || json.Unmarshal(raw, &selectors) != nil {
		return
	}
	selectors = slices.DeleteFunc(selectors, func(selector string) bool {
		return slices.ContainsFunc(c.tags.outbounds, func(tag string) bool { return strings.HasPrefix(tag, selector) })
	})
	if len(selectors) > 0 {
		c.ineffective(path, "no outbound has a tag that starts with %s", quoted(selectors))
	}
}

func (c *usageChecker) checkInboundTags(path string, raw json.RawMessage) {
	var tags StringList
	if !c.checksTags() || json.Unmarshal(raw, &tags) != nil {
		return
	}
	all := len(tags)
	tags = slices.DeleteFunc(tags, func(tag string) bool { return slices.Contains(c.tags.inbounds, tag) })
	switch {
	case len(tags) == 0:
	case len(tags) == all:
		c.ineffective(path, "no inbound has the tag %s, so the rule never matches", quoted(tags))
	default:
		c.ineffective(path, "no inbound has the tag %s", quoted(tags))
	}
}

func quoted(list []string) string {
	items := make([]string, len(list))
	for i, item := range list {
		items[i] = fmt.Sprintf("%q", item)
	}
	return strings.Join(items, " or ")
}

// configTags has the tags that traffic can come from and go to.
type configTags struct {
	inbounds, outbounds []string
}

// tagsOf returns the tags in a config, or nil if there can be others: the
// handler service adds inbounds and outbounds while Xray runs.
func tagsOf(config *Config) *configTags {
	tags := new(configTags)
	if config.API != nil {
		if slices.ContainsFunc(config.API.Services, func(s string) bool { return strings.EqualFold(s, "HandlerService") }) {
			return nil
		}
		if config.API.Listen == "" { // otherwise the API has no outbound
			tags.outbounds = append(tags.outbounds, config.API.Tag)
		}
	}
	if config.Metrics != nil {
		tag := config.Metrics.Tag
		if tag == "" {
			tag = "Metrics" // as MetricsConfig.Build
		}
		tags.outbounds = append(tags.outbounds, tag)
	}
	if config.DNSConfig != nil {
		tags.inbounds = append(tags.inbounds, config.DNSConfig.Tag)
		for _, server := range config.DNSConfig.Servers {
			if server != nil {
				tags.inbounds = append(tags.inbounds, server.Tag)
			}
		}
	}
	for _, inbound := range config.InboundConfigs {
		tags.inbounds = append(tags.inbounds, inbound.Tag)
		if !strings.EqualFold(inbound.Protocol, "vless") || inbound.Settings == nil {
			continue
		}
		settings := parseFields(*inbound.Settings)
		for _, name := range []string{"users", "clients"} {
			var users []json.RawMessage
			_ = json.Unmarshal(settings[name], &users)
			for _, user := range users {
				tags.outbounds = append(tags.outbounds, parseFields(user).object("reverse").tag("tag"))
			}
		}
	}
	for _, outbound := range config.OutboundConfigs {
		tags.outbounds = append(tags.outbounds, outbound.Tag)
		if outbound.Settings == nil {
			continue
		}
		switch settings := parseFields(*outbound.Settings); strings.ToLower(outbound.Protocol) {
		case "loopback":
			tags.inbounds = append(tags.inbounds, settings.tag("inboundTag"))
		case "vless":
			tags.inbounds = append(tags.inbounds, settings.object("reverse").tag("tag"))
		}
	}
	return tags
}

// transportOf returns the transport that the fields of a StreamConfig select,
// or "" if there is no such one.
func transportOf(stream jsonFields) string {
	name := stream.string("network")
	if method, found := stream["method"]; found && string(method) != "null" {
		name = stream.string("method")
	}
	return transportNames[name]
}

// runsOnUDP tells whether a transport sends UDP packets and no TCP.
func runsOnUDP(transport string, stream jsonFields) bool {
	switch transport {
	case "mkcp", "hysteria":
		return true
	case "xhttp", "xdrive":
		var alpn StringList
		_ = json.Unmarshal(stream.object("tlsSettings")["alpn"], &alpn)
		return stream.string("security") == "tls" && slices.Equal(alpn, StringList{"h3"})
	}
	return false
}

// jsonFields has the fields of a JSON object by their name in lower case.
type jsonFields map[string]json.RawMessage

// parseFields returns no fields if raw is not an object.
func parseFields(raw json.RawMessage) jsonFields {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil
	}
	fields := make(jsonFields, len(object))
	for name, value := range object {
		fields[strings.ToLower(name)] = value
	}
	return fields
}

func (f jsonFields) object(name string) jsonFields {
	return parseFields(f[strings.ToLower(name)])
}

// tag returns a string as it is, or "" if the field is not one.
func (f jsonFields) tag(name string) string {
	var s string
	_ = json.Unmarshal(f[strings.ToLower(name)], &s)
	return s
}

// string returns a string in lower case, or "" if the field is not one.
func (f jsonFields) string(name string) string {
	return strings.ToLower(f.tag(name))
}

func (f jsonFields) isSet(name string) bool {
	value, found := f[strings.ToLower(name)]
	return found && !isDefaultValue(name, value)
}

// replaces tells whether winner, one of overriddenBy, replaces the other field.
func (f jsonFields) replaces(winner string) bool {
	if slices.Contains(winsIfSet, winner) {
		return f.isSet(winner)
	}
	value, found := f[strings.ToLower(winner)]
	return found && string(value) != "null"
}

func (f jsonFields) equal(a, b string) bool {
	var x, y any
	_ = json.Unmarshal(f[strings.ToLower(a)], &x)
	_ = json.Unmarshal(f[strings.ToLower(b)], &y)
	return reflect.DeepEqual(x, y)
}

// isEmptyValue tells whether a value has nothing in it. Unlike with
// isDefaultValue, zero is a value.
func isEmptyValue(raw json.RawMessage) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	switch v := value.(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// isDefaultValue tells whether the field name is as good as not there. Config
// generators write out all fields, most of them like this.
func isDefaultValue(name string, raw json.RawMessage) bool {
	var value any
	return json.Unmarshal(raw, &value) == nil && isDefault(name, value)
}

func isDefault(name string, value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case float64:
		return v == 0
	case string:
		switch strings.ToLower(name) {
		case "domainstrategy", "targetstrategy":
			return v == "" || strings.EqualFold(v, "AsIs")
		case "addressportstrategy", "security", "type": // the type of a header
			return v == "" || strings.EqualFold(v, "none")
		}
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		for name, item := range v {
			if !isDefault(name, item) {
				return false
			}
		}
		return true
	}
	return false
}
