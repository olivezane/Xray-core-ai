package serial_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
)

// restoreEnvironment undoes environment changes made by a config's env
// section, so that one fuzz input cannot change how the next one builds.
func restoreEnvironment(t *testing.T) {
	saved := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range saved {
			if k, v, ok := strings.Cut(kv, "="); ok {
				os.Setenv(k, v)
			}
		}
	})
}

// FuzzLoadJSONConfig decodes and builds untrusted JSON configs. Neither step
// may panic, whatever the input.
func FuzzLoadJSONConfig(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"log": {"loglevel": "warning"}, // comment
		  "inbounds": [{"port": 1080, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": true}}],
		  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]}`,
		`{"routing": {"domainStrategy": "IPIfNonMatch", "rules": [
		   {"type": "field", "ip": ["10.0.0.0/8", "fc00::/7"], "outboundTag": "direct"},
		   {"type": "field", "domain": ["full:example.com", "regexp:^a.*b$"], "port": "53,443-450", "outboundTag": "block"}]},
		  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]}`,
		`{"dns": {"servers": ["1.1.1.1", {"address": "8.8.8.8", "port": 53, "domains": ["full:a.example"]}],
		  "hosts": {"b.example": "10.0.0.2"}}}`,
		`{"inbounds": [{"port": "1000-1002", "protocol": "dokodemo-door", "settings": {"address": "1.2.3.4", "port": 80, "network": "tcp,udp"}}]}`,
		`{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "x.example", "port": 443,
		  "users": [{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "encryption": "none"}]}]},
		  "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/p"}}}]}`,
		`{"inbounds": [{"port": 0}]}`,
		`{"routing": {"rules": [{"type": "field"}]}}`,
		`[1, 2]`,
		`{"log": {`,
		`/* unterminated`,
		``,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		config, err := serial.DecodeJSONConfig(bytes.NewReader(data))
		if err != nil {
			return
		}
		restoreEnvironment(t)
		config.Build()
	})
}
