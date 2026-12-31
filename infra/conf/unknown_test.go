package conf

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestUnknownFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		want   []string
	}{
		{"empty", `{}`, nil},
		{"invalid", `{"inbounds": [`, nil},
		{"top level", `{"ruoting": {}, "log": {"loglevel": "warning"}}`, []string{"ruoting"}},
		{"case is ignored", `{"LOG": {"LogLevel": "warning"}}`, nil},
		{"comments", `{"_note": 1, "$schema": "", "#x": 1, "// x": {"y": 1}}`, nil},
		{
			"protocol settings",
			`{"inbounds": [{"protocol": "socks", "setings": {}}, {"protocol": "SOCKS", "settings": {"udp": true, "upd": true}}],
			  "outbounds": [{"protocol": "freedom", "settings": {"domainStrateg": "UseIP"}}]}`,
			[]string{"inbounds[0].setings", "inbounds[1].settings.upd", "outbounds[0].settings.domainStrateg"},
		},
		{"unknown protocol", `{"inbounds": [{"protocol": "nope", "settings": {"a": 1}}]}`, nil},
		{
			"users",
			`{"inbounds": [{"protocol": "vless", "settings": {"clients": [{"id": "a", "email": "b", "level": 0, "flow": "", "emial": "c"}]}},
			  {"protocol": "vmess", "settings": {"users": [{"id": "a", "email": "b", "alterId": 0}]}}]}`,
			[]string{"inbounds[0].settings.clients[0].emial", "inbounds[1].settings.users[0].alterId"},
		},
		{
			"routing",
			`{"routing": {"rules": [{"type": "field", "ruleTag": "a", "outboundTag": "b", "domian": [], "attrs": {"x": "y"}}],
			  "balancers": [{"tag": "a", "strategy": {"type": "leastLoad", "settings": {"expected": 1, "expcted": 1}}}]}}`,
			[]string{"routing.balancers[0].strategy.settings.expcted", "routing.rules[0].domian"},
		},
		{
			"default strategy",
			`{"routing": {"balancers": [{"strategy": {"settings": {"expected": 1}}}]}}`,
			[]string{"routing.balancers[0].strategy.settings.expected"},
		},
		{
			"dns",
			`{"dns": {"hosts": {"a.b": "1.1.1.1"}, "servers": ["1.1.1.1", {"address": "8.8.8.8", "domain": []}]}}`,
			[]string{"dns.servers[1].domain"},
		},
		{"fakedns pool", `{"fakedns": {"ipPool": "a", "size": 1}}`, []string{"fakedns.size"}},
		{"fakedns pools", `{"fakedns": [{"ipPool": "a", "size": 1}]}`, []string{"fakedns[0].size"}},
		{
			"transport",
			`{"inbounds": [{"streamSettings": {
			  "sockopt": {"tcpFastOpen": true, "happyEyeballs": {"tryDelay": 1}},
			  "rawSettings": {"header": {"type": "http", "request": {"methd": "GET"}}},
			  "xhttpSettings": {"path": "/", "extra": {"xmux": {"maxConcurency": 1}}},
			  "finalmask": {"tcp": [{"type": "fragment", "settings": {"lenght": 1}}]}}}]}`,
			[]string{
				"inbounds[0].streamSettings.finalmask.tcp[0].settings.lenght",
				"inbounds[0].streamSettings.rawSettings.header.request.methd",
				"inbounds[0].streamSettings.sockopt.happyEyeballs.tryDelay",
				"inbounds[0].streamSettings.xhttpSettings.extra.xmux.maxConcurency",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnknownFields([]byte(tc.config)); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Everything in a config whose fields UnknownFields does not check. When this
// test fails for a new raw field that is decoded into a struct, add it to
// rawFieldTypes; otherwise add it here.
func TestUnknownFieldsCoverage(t *testing.T) {
	want := []string{
		// Not objects.
		"Address", "Duration", "Int32Range", "NetworkList", "PortList", "StringList",
		"CustomTransformArg.bytes", "NoiseItem.packet", "TCPItem.packet", "UDPItem.packet",
		"REALITYConfig.dest", "REALITYConfig.target", "TrojanInboundFallback.dest", "VLessInboundFallback.dest",
		"SocketConfig.tcpFastOpen",
		// Any key is allowed.
		"HostsWrapper",
		// Parsed by the transport.
		"SplitHTTPConfig.h2Params", "XDriveConfig.template",
		// Not used.
		"KCPConfig.header",
		// Removed features, which Build reports.
		"Config.reverse", "Config.transport", "OutboundDetourConfig.mux", "OutboundDetourConfig.proxySettings",
		"HTTPClientConfig.servers", "ShadowsocksClientConfig.servers", "SocksClientConfig.servers", "TrojanClientConfig.servers",
		"VLessOutboundConfig.vnext", "VMessOutboundConfig.vnext",
	}

	var got []string
	seen := make(map[reflect.Type]bool)
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array || typ.Kind() == reflect.Map {
			if typ.Kind() != reflect.Pointer && checkedType(typ) == nil {
				break
			}
			typ = typ.Elem()
		}
		if seen[typ] {
			return
		}
		seen[typ] = true
		if checkedType(typ) == nil {
			got = append(got, typ.Name())
			return
		}
		if typ.Kind() != reflect.Struct {
			return
		}
		for _, field := range reflect.VisibleFields(typ) {
			tag := field.Tag.Get("json")
			if !field.IsExported() || tag == "-" || (field.Anonymous && tag == "") {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			elem := field.Type
			for elem != rawMessageType && (elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Slice || elem.Kind() == reflect.Map) {
				elem = elem.Elem()
			}
			if elem == rawMessageType || elem.Kind() == reflect.Interface {
				if rawFieldTypes[rawField{typ, name}] == nil {
					got = append(got, typ.Name()+"."+name)
				}
				continue
			}
			visit(field.Type)
		}
	}
	visit(reflect.TypeFor[Config]())
	visit(reflect.TypeFor[FakeDNSPoolElementConfig]())
	visit(reflect.TypeFor[routerFieldRule]())
	visit(reflect.TypeFor[VMessAccount]())
	for _, loader := range []*JSONConfigLoader{
		inboundConfigLoader, outboundConfigLoader, strategyConfigLoader, tcpmaskLoader, udpmaskLoader, tcpHeaderLoader,
	} {
		for _, creator := range loader.cache {
			visit(reflect.TypeOf(creator()))
		}
	}

	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		for _, name := range got {
			if !slices.Contains(want, name) {
				t.Errorf("%s is not checked for unknown fields", name)
			}
		}
		for _, name := range want {
			if !slices.Contains(got, name) {
				t.Errorf("%s is listed but not found", name)
			}
		}
	}
}
