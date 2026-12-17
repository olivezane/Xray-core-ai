package serial_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"
)

func writeConfigs(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func sources(dir string, format string, names ...string) []*configpb.ConfigSource {
	var s []*configpb.ConfigSource
	for _, name := range names {
		s = append(s, &configpb.ConfigSource{Name: filepath.Join(dir, name), Format: format})
	}
	return s
}

// A config split over files builds to the same runtime config as the one
// file it merges into.
func TestMergedFilesBuildLikeOneFile(t *testing.T) {
	dir := writeConfigs(t, map[string]string{
		"00_base.json": `{
			"log": {"loglevel": "warning"},
			"inbounds": [{"tag": "socks", "port": 1080, "listen": "127.0.0.1", "protocol": "socks"}],
			"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
		}`,
		"10_override.jsonc": `{
			// replaces socks, adds http, and puts proxy before the existing outbounds
			"inbounds": [{"tag": "socks", "port": 1081, "listen": "127.0.0.1", "protocol": "socks"},
			             {"tag": "http", "port": 8080, "listen": "127.0.0.1", "protocol": "http"}],
			"outbounds": [{"tag": "proxy", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}]
		}`,
		"20_tail.json": `{"outbounds": [{"tag": "last", "protocol": "blackhole"}]}`,
		"merged.json": `{
			"log": {"loglevel": "warning"},
			"inbounds": [{"tag": "socks", "port": 1081, "listen": "127.0.0.1", "protocol": "socks"},
			             {"tag": "http", "port": 8080, "listen": "127.0.0.1", "protocol": "http"}],
			"outbounds": [{"tag": "proxy", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
			              {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"},
			              {"tag": "last", "protocol": "blackhole"}]
		}`,
	})
	merged, err := serial.BuildConfig(sources(dir, "json", "00_base.json", "10_override.jsonc", "20_tail.json"))
	if err != nil {
		t.Fatal(err)
	}
	single, err := serial.BuildConfig(sources(dir, "json", "merged.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(merged, single) {
		t.Fatal("the merged files build differently from the single file")
	}
	if merged.Outbound[0].Tag != "proxy" || merged.Outbound[3].Tag != "last" {
		t.Fatalf("outbound order = %v", merged.Outbound)
	}
}

// The same config in each text format builds to the same runtime config.
func TestFormatsBuildAlike(t *testing.T) {
	dir := writeConfigs(t, map[string]string{
		"c.json": `{"inbounds": [{"tag": "in", "port": 1080, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": true}}],
			"outbounds": [{"tag": "out", "protocol": "freedom"}]}`,
		"c.yaml": "inbounds:\n  - tag: in\n    port: 1080\n    listen: 127.0.0.1\n    protocol: socks\n    settings:\n      udp: true\noutbounds:\n  - tag: out\n    protocol: freedom\n",
		"c.toml": "[[inbounds]]\ntag = \"in\"\nport = 1080\nlisten = \"127.0.0.1\"\nprotocol = \"socks\"\n[inbounds.settings]\nudp = true\n\n[[outbounds]]\ntag = \"out\"\nprotocol = \"freedom\"\n",
	})
	want, err := serial.BuildConfig(sources(dir, "json", "c.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ name, format string }{{"c.yaml", "yaml"}, {"c.toml", "toml"}} {
		got, err := serial.BuildConfig(sources(dir, f.format, f.name))
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		if !proto.Equal(got, want) {
			t.Errorf("%s builds differently from JSON", f.name)
		}
	}
	// A protobuf config is the built config itself: it must round-trip.
	data, err := proto.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var decoded configpb.Config
	if err := proto.Unmarshal(data, &decoded); err != nil || !proto.Equal(&decoded, want) {
		t.Fatalf("protobuf config did not round-trip: %v", err)
	}
}

// A build error names the merged position, the tag and the file of the
// outbound at fault.
func TestBuildErrorNamesTheSourceFile(t *testing.T) {
	dir := writeConfigs(t, map[string]string{
		"00_base.json": `{"outbounds": [{"tag": "direct", "protocol": "freedom"}]}`,
		"10_bad.json":  `{"outbounds": [{"tag": "broken", "protocol": "no-such-protocol"}]}`,
	})
	_, err := serial.BuildConfig(sources(dir, "json", "00_base.json", "10_bad.json"))
	if err == nil {
		t.Fatal("an unknown protocol built")
	}
	for _, want := range []string{`outbounds[0]`, `tag "broken"`, filepath.Join(dir, "10_bad.json")} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// The file an inbound came from is for messages only: -dump leaves it out.
func TestMergedDumpLeavesSourcesOut(t *testing.T) {
	dir := writeConfigs(t, map[string]string{
		"a.json": `{"inbounds": [{"tag": "in", "port": 1080, "protocol": "socks"}]}`,
	})
	dump, err := serial.MergeConfigFromFiles(sources(dir, "json", "a.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, "a.json") || strings.Contains(dump, `"-"`) {
		t.Fatalf("the dump shows the source file:\n%s", dump)
	}
}
