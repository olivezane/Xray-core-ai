package conf

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// ineffectiveFields returns "file: path: reason" of each field.
func ineffectiveFields(t *testing.T, contents ...string) []string {
	t.Helper()
	merged := new(Config)
	var files []ConfigFile
	for i, content := range contents {
		name := string(rune('a' + i))
		config := new(Config)
		if err := json.Unmarshal([]byte(content), config); err != nil {
			t.Fatal(err)
		}
		for j := range config.InboundConfigs {
			config.InboundConfigs[j].Source = name
		}
		for j := range config.OutboundConfigs {
			config.OutboundConfigs[j].Source = name
		}
		if i == 0 {
			merged = config
		} else {
			merged.Override(config, name)
		}
		files = append(files, ConfigFile{Name: name, Data: []byte(content)})
	}
	var got []string
	for _, field := range IneffectiveFields(files, merged) {
		got = append(got, field.File+": "+field.Path+": "+field.Reason)
	}
	return got
}

func TestIneffectiveFields(t *testing.T) {
	const (
		in  = "a: inbounds[0]."
		out = "a: outbounds[0]."
	)
	inbound := func(protocol, stream string) string {
		return `{"inbounds": [{"protocol": "` + protocol + `", "streamSettings": ` + stream + `}]}`
	}
	outbound := func(protocol, stream string) string {
		return `{"outbounds": [{"protocol": "` + protocol + `", "streamSettings": ` + stream + `}]}`
	}
	const (
		onlyIn  = ": only inbounds use it"
		onlyOut = ": only outbounds use it"
	)
	for _, tc := range []struct {
		name   string
		config string
		want   []string
	}{
		{"empty", `{}`, nil},
		{
			"sockopt of an outbound in an inbound",
			inbound("vless", `{"sockopt": {"mark": 1, "tcpFastOpen": true, "dialerProxy": "x", "domainStrategy": "UseIP", "interface": "a"}}`),
			[]string{in + "streamSettings.sockopt.dialerProxy" + onlyOut, in + "streamSettings.sockopt.domainStrategy" + onlyOut},
		},
		{
			"sockopt of an inbound in an outbound",
			outbound("vless", `{"sockopt": {"mark": 1, "acceptProxyProtocol": true, "V6Only": true}}`),
			[]string{out + "streamSettings.sockopt.V6Only" + onlyIn, out + "streamSettings.sockopt.acceptProxyProtocol" + onlyIn},
		},
		{
			"defaults",
			inbound("vless", `{"network": "tcp", "security": "none", "tlsSettings": {"serverName": "", "certificates": []}, "realitySettings": null,
			  "wsSettings": {}, "kcpSettings": {"header": {"type": "none"}},
			  "sockopt": {"dialerProxy": "", "domainStrategy": "AsIs", "addressPortStrategy": "none", "penetrate": false, "happyEyeballs": null}}`),
			nil,
		},
		{
			"tls",
			`{"inbounds": [{"protocol": "vless", "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a", "alpn": ["h2"], "fingerprint": "chrome",
			  "certificates": [{"certificateFile": "a", "keyFile": "b"}, {"certificateFile": "a", "usage": "verify"}]}}}],
			  "outbounds": [{"protocol": "vless", "streamSettings": {"security": "TLS", "tlsSettings": {"serverName": "a", "rejectUnknownSni": true,
			  "certificates": [{"usage": "verify", "certificateFile": "a", "keyFile": "b"}]}}}]}`,
			[]string{
				in + "streamSettings.tlsSettings.certificates[1].usage: only outbounds use certificates to verify",
				in + "streamSettings.tlsSettings.fingerprint" + onlyOut,
				in + "streamSettings.tlsSettings.serverName" + onlyOut,
				out + "streamSettings.tlsSettings.certificates[0].keyFile" + onlyIn,
				out + "streamSettings.tlsSettings.rejectUnknownSni" + onlyIn,
			},
		},
		{
			"reality",
			`{"inbounds": [{"protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"target": 443, "dest": 80, "show": true, "publicKey": "a"}}}],
			  "outbounds": [{"protocol": "vless", "streamSettings": {"security": "reality", "realitySettings": {"password": "a", "publicKey": "b", "maxTimeDiff": 1}}}]}`,
			[]string{
				in + `streamSettings.realitySettings.dest: "target" replaces it`,
				in + "streamSettings.realitySettings.publicKey" + onlyOut,
				out + "streamSettings.realitySettings.maxTimeDiff" + onlyIn,
				out + `streamSettings.realitySettings.publicKey: "password" replaces it`,
			},
		},
		{
			"other transport and security",
			inbound("vless", `{"network": "ws", "wsSettings": {"path": "/"}, "grpcSettings": {"serviceName": "a"}, "tlsSettings": {"alpn": ["h2"]}}`),
			[]string{
				in + "streamSettings.grpcSettings: the transport is websocket",
				in + `streamSettings.tlsSettings: "security" is "none"`,
			},
		},
		{
			"replaced",
			outbound("vless", `{"method": "raw", "network": "ws", "rawSettings": {"header": {"type": "http"}}, "tcpSettings": {"header": {"type": "none"}, "acceptProxyProtocol": true}}`),
			[]string{
				out + `streamSettings.network: "method" replaces it`,
				out + `streamSettings.tcpSettings: "rawSettings" replaces it`,
			},
		},
		{
			"replaced by an empty one",
			`{"inbounds": [{"protocol": "http", "settings": {"accounts": [], "users": [{"user": "a", "pass": "b"}]},
			  "streamSettings": {"rawSettings": {}, "tcpSettings": {"header": {"type": "http"}}}}],
			  "outbounds": [{"protocol": "vless", "streamSettings": {"rawSettings": null, "tcpSettings": {"header": {"type": "http"}},
			  "security": "reality", "realitySettings": {"password": "", "publicKey": "a"}}}]}`,
			[]string{
				in + `settings.users: "accounts" replaces it`,
				in + `streamSettings.tcpSettings: "rawSettings" replaces it`,
			},
		},
		{
			"same value twice",
			`{"routing": {"rules": [{"domain": ["a"], "domains": ["a"], "outboundTag": "a"}]}, "outbounds": [{"tag": "a"}]}`,
			nil,
		},
		{
			"websocket headers",
			inbound("vless", `{"network": "ws", "wsSettings": {"headers": {"Host": "a", "User-Agent": "b"}}}`),
			[]string{in + "streamSettings.wsSettings.headers.User-Agent" + onlyOut},
		},
		{
			"xhttp",
			`{"inbounds": [{"protocol": "vless", "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/", "noSSEHeader": true, "xmux": {"maxConnections": 1}}}}],
			  "outbounds": [{"protocol": "vless", "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/", "xPaddingBytes": 1,
			  "extra": {"mode": "auto", "noSSEHeader": true, "xmux": {"maxConnections": 1},
			  "downloadSettings": {"address": "a", "port": 1, "network": "xhttp", "sockopt": {"v6only": true}}}}}}]}`,
			[]string{
				in + "streamSettings.xhttpSettings.xmux" + onlyOut,
				out + "streamSettings.xhttpSettings.extra.downloadSettings.sockopt.v6only" + onlyIn,
				out + `streamSettings.xhttpSettings.extra.mode: it is only read outside of "extra"`,
				out + "streamSettings.xhttpSettings.extra.noSSEHeader" + onlyIn,
				out + `streamSettings.xhttpSettings.xPaddingBytes: with "extra", only "host", "path" and "mode" are read outside of it`,
			},
		},
		{
			"address",
			outbound("vless", `{"address": "a", "port": 1}`),
			[]string{
				out + `streamSettings.address: only "downloadSettings" and the xdrive transport use it`,
				out + `streamSettings.port: only "downloadSettings" and the xdrive transport use it`,
			},
		},
		{
			"xdrive connects on both sides",
			inbound("vless", `{"network": "xdrive", "address": "a", "security": "tls", "tlsSettings": {"serverName": "a", "rejectUnknownSni": true}, "sockopt": {"domainStrategy": "UseIP"}}`),
			[]string{in + "streamSettings.tlsSettings.rejectUnknownSni: the xdrive transport does not listen"},
		},
		{
			"finalmask",
			`{"inbounds": [{"protocol": "vless", "streamSettings": {"network": "kcp", "finalmask": {"tcp": [{"type": "fragment"}], "udp": [{"type": "noise"}]}}}],
			  "outbounds": [{"protocol": "trojan", "streamSettings": {"finalmask": {"tcp": [{"type": "fragment"}], "udp": [{"type": "noise"}], "quicParams": {"congestion": "bbr"}}}}]}`,
			[]string{
				in + "streamSettings.finalmask.tcp: mkcp runs on UDP here",
				out + "streamSettings.finalmask.quicParams: raw does not run on QUIC",
				out + "streamSettings.finalmask.udp: trojan over raw does not send UDP packets",
			},
		},
		{
			"finalmask of a proxy that sends UDP",
			outbound("shadowsocks", `{"finalmask": {"udp": [{"type": "noise"}]}}`),
			nil,
		},
		{
			"xhttp over h3",
			outbound("vless", `{"network": "xhttp", "security": "tls", "tlsSettings": {"alpn": "h3"}, "finalmask": {"udp": [{"type": "noise"}], "quicParams": {"congestion": "bbr"}}}`),
			nil,
		},
		{
			"xhttp over h2",
			outbound("vless", `{"network": "xhttp", "security": "tls", "tlsSettings": {"alpn": ["h2"]}, "finalmask": {"quicParams": {"congestion": "bbr"}}}`),
			[]string{out + `streamSettings.finalmask.quicParams: xhttp only runs on QUIC with TLS and "alpn": ["h3"]`},
		},
		{"no transport", outbound("blackhole", `{"network": "ws"}`), []string{out + "streamSettings: a blackhole outbound has no transport"}},
		{
			"tun",
			`{"inbounds": [{"protocol": "tun", "port": 1, "listen": "127.0.0.1", "tag": "a"}]}`,
			[]string{in + "listen: a tun inbound does not listen on a port", in + "port: a tun inbound does not listen on a port"},
		},
		{
			"wireguard",
			outbound("wireguard", `{"network": "tcp", "security": "tls", "sockopt": {"mark": 1}, "finalmask": {"udp": [{"type": "noise"}]}}`),
			[]string{out + `streamSettings.security: wireguard only uses "sockopt" and "finalmask.udp"`},
		},
		{
			"wireguard peers",
			`{"inbounds": [{"protocol": "wireguard", "settings": {"peers": [{"email": "a", "endpoint": "b"}]}}],
			  "outbounds": [{"protocol": "wireguard", "settings": {"peers": [{"email": "a", "endpoint": "b"}]}}]}`,
			[]string{in + "settings.peers[0].endpoint" + onlyOut, out + "settings.peers[0].email" + onlyIn},
		},
		{
			"users",
			`{"inbounds": [{"protocol": "vmess", "settings": {"clients": [{"id": "a", "security": "auto"}], "users": [{"id": "b"}]}}]}`,
			[]string{in + "settings.clients[0].security" + onlyOut, in + `settings.users: "clients" replaces it`},
		},
		{
			"socks without auth",
			`{"inbounds": [{"protocol": "socks", "settings": {"accounts": [{"user": "a", "pass": "b"}]}},
			  {"protocol": "mixed", "settings": {"auth": "password", "accounts": [{"user": "a", "pass": "b"}]}}]}`,
			[]string{in + `settings.accounts: "auth" is not "password", so anyone can connect`},
		},
		{
			"happyEyeballs",
			`{"outbounds": [
			  {"protocol": "vless", "streamSettings": {"sockopt": {"happyEyeballs": {"tryDelayMs": 250}}}},
			  {"protocol": "vless", "streamSettings": {"sockopt": {"domainStrategy": "UseIP", "happyEyeballs": {"tryDelayMs": 250}}}},
			  {"protocol": "vless", "streamSettings": {"sockopt": {"domainStrategy": "UseIP", "happyEyeballs": {"interleave": 2}}}},
			  {"protocol": "freedom", "targetStrategy": "UseIP", "streamSettings": {"sockopt": {"happyEyeballs": {"tryDelayMs": 250}}}}]}`,
			[]string{
				out + `streamSettings.sockopt.happyEyeballs: it needs a "domainStrategy" that resolves domains`,
				`a: outbounds[2].streamSettings.sockopt.happyEyeballs: it needs a "tryDelayMs"`,
			},
		},
		{
			"dialerProxy",
			`{"outbounds": [{"sendThrough": "1.1.1.1", "streamSettings": {"sockopt": {"dialerProxy": "a"}}}, {"tag": "a", "streamSettings": {"sockopt": {"dialerProxy": "b"}}}]}`,
			[]string{
				out + `sendThrough: the outbound in "dialerProxy" connects instead`,
				`a: outbounds[1].streamSettings.sockopt.dialerProxy: no outbound has the tag "b", so connections fail`,
			},
		},
		{
			"tags",
			`{"inbounds": [{"tag": "in"}], "outbounds": [{"tag": "proxy-1"}],
			  "routing": {"rules": [{"inboundTag": ["in"], "outboundTag": "proxy-1"}, {"inboundTag": ["in", "i"], "outboundTag": "proxy"}, {"inboundTag": "i,n", "balancerTag": "b"}],
			  "balancers": [{"tag": "b", "selector": ["proxy", "direct"], "fallbackTag": "direct"}]},
			  "observatory": {"subjectSelector": ["prxy"]}}`,
			[]string{
				`a: observatory.subjectSelector: no outbound has a tag that starts with "prxy"`,
				`a: routing.balancers[0].fallbackTag: no outbound has the tag "direct", so there is no fallback`,
				`a: routing.balancers[0].selector: no outbound has a tag that starts with "direct"`,
				`a: routing.rules[1].inboundTag: no inbound has the tag "i"`,
				`a: routing.rules[1].outboundTag: no outbound has the tag "proxy", so what the rule matches is dropped`,
				`a: routing.rules[2].inboundTag: no inbound has the tag "i" or "n", so the rule never matches`,
			},
		},
		{
			"tags from elsewhere",
			`{"api": {"tag": "api"}, "metrics": {"listen": "a"}, "dns": {"tag": "dns", "servers": ["1.1.1.1", {"address": "1.1.1.1", "tag": "server"}]},
			  "inbounds": [{"protocol": "vless", "settings": {"clients": [{"id": "a", "reverse": {"tag": "portal"}}]}}],
			  "outbounds": [{"protocol": "loopback", "settings": {"inboundTag": "loop"}}, {"protocol": "vless", "settings": {"reverse": {"tag": "bridge"}}}],
			  "routing": {"rules": [{"inboundTag": ["dns", "server", "loop", "bridge"], "outboundTag": "api"}, {"port": 1, "outboundTag": "portal"}, {"port": 1, "outboundTag": "Metrics"}]}}`,
			nil,
		},
		{
			"api with its own listener",
			`{"api": {"tag": "api", "listen": "127.0.0.1:1"}, "routing": {"rules": [{"port": 1, "outboundTag": "api"}]}}`,
			[]string{`a: routing.rules[0].outboundTag: no outbound has the tag "api", so what the rule matches is dropped`},
		},
		{
			"tags added through the API",
			`{"api": {"tag": "api", "services": ["handlerservice"]}, "routing": {"rules": [{"inboundTag": "a", "outboundTag": "b"}]}}`,
			nil,
		},
		{
			"rules",
			`{"outbounds": [{"tag": "a"}], "routing": {"rules": [{"network": "tcp", "outboundTag": "a"}, {"network": "tcp,udp", "port": 53, "outboundTag": "a"},
			  {"type": "field", "network": "tcp,udp", "domain": [], "outboundTag": "a"}, {"port": 1, "outboundTag": "a", "balancerTag": "b"}]}}`,
			[]string{
				"a: routing.rules[3]: rules[2] matches everything, so no rule after it is used",
				`a: routing.rules[3].balancerTag: "outboundTag" replaces it`,
			},
		},
		{
			"conditions that look empty",
			`{"inbounds": [{"tag": "none"}], "outbounds": [{"tag": "a"}], "routing": {"rules": [{"network": "tcp,udp", "port": 0, "outboundTag": "a"},
			  {"network": "tcp,udp", "attrs": {"x": ""}, "outboundTag": "a"}, {"network": "tcp,udp", "inboundTag": "none", "outboundTag": "a"}, {"port": 1, "outboundTag": "a"}]}}`,
			nil,
		},
		{
			"tags that look like defaults",
			`{"outbounds": [{"streamSettings": {"sockopt": {"dialerProxy": "none"}}}], "routing": {"rules": [{"port": 1, "outboundTag": "AsIs"}]}}`,
			[]string{
				out + `streamSettings.sockopt.dialerProxy: no outbound has the tag "none", so connections fail`,
				`a: routing.rules[0].outboundTag: no outbound has the tag "AsIs", so what the rule matches is dropped`,
			},
		},
		{"catch-all at the end", `{"outbounds": [{"tag": "a"}], "routing": {"rules": [{"port": 1, "outboundTag": "a"}, {"network": ["tcp", "udp"], "outboundTag": "a"}]}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ineffectiveFields(t, tc.config); !slices.Equal(got, tc.want) {
				t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// Tags are looked up in all files, and only for what is left after merging.
func TestIneffectiveFieldsOfFiles(t *testing.T) {
	got := ineffectiveFields(t,
		`{"inbounds": [{"tag": "replaced", "protocol": "socks", "settings": {"accounts": [{"user": "a", "pass": "b"}]}},
		  {"tag": "kept", "protocol": "socks", "settings": {"accounts": [{"user": "a", "pass": "b"}]}}],
		  "routing": {"rules": [{"port": 1, "outboundTag": "gone"}]}, "outbounds": [
		  {"tag": "replaced", "streamSettings": {"sockopt": {"dialerProxy": "gone"}}},
		  {"tag": "kept", "streamSettings": {"sockopt": {"dialerProxy": "gone", "v6only": true}}}]}`,
		`{"inbounds": [{"tag": "replaced", "protocol": "http"}], "routing": {"rules": [{"port": 1, "outboundTag": "kept"}, {"port": 1, "outboundTag": "typo"}]}, "outbounds": [{"tag": "replaced"}]}`,
	)
	want := []string{
		`a: inbounds[1].settings.accounts: "auth" is not "password", so anyone can connect`,
		`a: outbounds[1].streamSettings.sockopt.dialerProxy: no outbound has the tag "gone", so connections fail`,
		`a: outbounds[1].streamSettings.sockopt.v6only: only inbounds use it`,
		`b: routing.rules[1].outboundTag: no outbound has the tag "typo", so what the rule matches is dropped`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The tables name fields and transports of the structs, which can change.
func TestIneffectiveFieldsTables(t *testing.T) {
	check := func(owner reflect.Type, name string) {
		if found, typ := jsonField(owner, name); typ == nil || found != name {
			t.Errorf("%s has no field %q", owner, name)
		}
	}
	for field := range usedOnlyBy {
		check(field.owner, field.name)
	}
	for field, winner := range overriddenBy {
		check(field.owner, field.name)
		check(field.owner, winner)
	}
	for _, winner := range winsIfSet {
		if !slices.Contains(slices.Collect(maps.Values(overriddenBy)), winner) {
			t.Errorf("overriddenBy has no %q", winner)
		}
	}

	for name, want := range transportNames {
		if name == "" {
			continue
		}
		if got, err := TransportProtocol(name).Build(); err != nil || got != want {
			t.Errorf("transport %q is %q, %v; want %q", name, got, err, want)
		}
	}
	stream := reflect.TypeFor[StreamConfig]()
	for i := range stream.NumField() {
		name := stream.Field(i).Tag.Get("json")
		if name == "tlsSettings" || name == "realitySettings" || !strings.HasSuffix(name, "Settings") {
			continue
		}
		transport := transportOfSettings[name]
		if transport == "" {
			t.Errorf("transportOfSettings misses %q", name)
		} else if transportNames[transport] != transport {
			t.Errorf("transportNames misses %q", transport)
		}
	}
	for name := range transportOfSettings {
		check(stream, name)
	}
}
