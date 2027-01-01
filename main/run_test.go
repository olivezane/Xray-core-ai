package main

import (
	"context"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunConfigCommands(t *testing.T) {
	if os.Getenv("XRAY_TEST_CONFIG_COMMAND") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		main()
		return
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "config.yaml")
	script := filepath.Join(dir, "config.lua")
	binary := filepath.Join(dir, "config.pb")
	message := filepath.Join(dir, "user.tmsg")
	for path, body := range map[string]string{
		config:  "{}",
		script:  "{}",
		binary:  "",
		message: `{"type":"xray.app.dispatcher.Config","value":""}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Open(script)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		input io.Reader
	}{
		{"format override", []string{"run", "-test", "-format", "json", "-c", config}, 0, nil},
		{"invalid extension", []string{"run", "-test", "-format", "json", "-c", script}, 23, nil},
		{"default command", []string{"-test", "-format", "json", "-c", script}, 23, nil},
		{"protobuf config", []string{"run", "-test", "-c", binary}, 0, nil},
		{"protobuf error", []string{"run", "-test", "-format", "protobuf", "-c", script}, 23, nil},
		{"merged source", []string{"run", "-test", "-format", "json", "-c", config, "-c", script}, 23, nil},
		{"dump", []string{"run", "-dump", "-c", config}, 0, nil},
		{"stdin pipe", []string{"run", "-test", "-c", "stdin:"}, 0, nil},
		{"stdin file", []string{"run", "-test", "-c", "stdin:"}, 0, file},
		{"convert json", []string{"convert", "json", message}, 0, nil},
		{"convert pb", []string{"convert", "pb", "-debug", config}, 0, nil},
		{"convert pb stdin", []string{"convert", "pb", "-debug", "stdin:"}, 0, file},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := append([]string{"-test.run=^TestRunConfigCommands$", "--"}, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "XRAY_TEST_CONFIG_COMMAND=1")
			cmd.Stdin = strings.NewReader("{}")
			if tc.input != nil {
				if _, err := file.Seek(0, io.SeekStart); err != nil {
					t.Fatal(err)
				}
				cmd.Stdin = tc.input
			}
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.code {
				t.Fatalf("exit code = %d, want %d: %v\n%s", code, tc.code, err, output)
			}
			if tc.code == 23 && !strings.Contains(string(output), "failed to load config files") {
				t.Fatalf("missing config error:\n%s", output)
			}
		})
	}
}

func TestRunTestFlag(t *testing.T) {
	if os.Getenv("XRAY_TEST_RUN_TEST_FLAG") == "1" && len(flag.Args()) > 0 {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		main()
		return
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good.json", `{
  // comments are fine
  "outbounds": [{"protocol": "freedom"}]
}`)
	typo := write("typo.json", `{"outbounds": [{"protocol": "freedom", "setings": {}}]}`)
	yaml := write("typo.yaml", "outbounds:\n  - protocol: freedom\n    setings: {}\n")
	toml := write("typo.toml", "[[outbounds]]\nprotocol = \"freedom\"\nsetings = \"\"\n")
	ineffective := write("ineffective.json", `{"outbounds": [{"protocol": "freedom", "streamSettings": {"sockopt": {"v6only": true}}}]}`)
	reality := write("reality.json", `{"inbounds": [{"protocol": "vless", "port": 443, "settings": {"decryption": "none"}, "streamSettings": {
  "security": "reality", "realitySettings": {"fingerprint": "chrome", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}]}`)
	unusedReality := write("unused_reality.json", `{"inbounds": [{"protocol": "wireguard", "port": 443, "settings": {"secretKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="}, "streamSettings": {
  "security": "reality", "realitySettings": {"fingerprint": "chrome", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}]}`)
	invalid := write("invalid.json", `{"outbounds": [{"protocl": "freedom"}]}`)
	tags := write("tags.json", `{"outbounds": [{"protocol": "freedom", "tag": "a"}, {"protocol": "freedom", "tag": "a"}]}`)
	script := write("script.json", `{"routing": {"script": "not lua ("}}`)
	protobuf := write("config.pb", "")
	const unknown = `Unknown field "outbounds[0].setings" in `

	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		output []string
	}{
		{"good", []string{"-test", "-strict", "-c", good}, 0, nil},
		{"unknown field", []string{"-test", "-c", typo}, 0, []string{unknown + typo}},
		{"unknown field strict", []string{"-test", "-strict", "-c", typo}, 23, []string{unknown + typo, "1 ignored field"}},
		{"ineffective field", []string{"-test", "-c", ineffective}, 0, []string{`Ineffective field "outbounds[0].streamSettings.sockopt.v6only" in ` + ineffective + ": only inbounds use it"}},
		{"ineffective field strict", []string{"-test", "-strict", "-c", ineffective}, 23, []string{"1 ignored field"}},
		{"client reality in inbound", []string{"-test", "-c", reality}, 23, []string{`realitySettings.password" in ` + reality + ": only outbounds use it", `needs a "target"`}},
		{"client reality not used", []string{"-test", "-c", unusedReality}, 0, []string{`streamSettings.realitySettings" in ` + unusedReality + ": wireguard only uses"}},
		{"yaml", []string{"-test", "-c", yaml}, 0, []string{unknown + yaml}},
		{"toml", []string{"-test", "-c", toml}, 0, []string{unknown + toml}},
		{"multiple files", []string{"-test", "-c", good, "-c", typo}, 0, []string{unknown + typo}},
		{"stdin", []string{"-test", "-c", "stdin:"}, 0, []string{unknown + "stdin:"}},
		{"unknown field with error", []string{"-test", "-c", invalid}, 23, []string{`Unknown field "outbounds[0].protocl"`, "failed to load config files"}},
		{"instance error", []string{"-test", "-c", tags}, 23, []string{"failed to create server", "existing tag"}},
		{"script error", []string{"-test", "-c", script}, 23, []string{"script"}},
		{"protobuf", []string{"-test", "-c", protobuf}, 0, nil},
		{"missing file", []string{"-test", "-c", filepath.Join(dir, "none.json")}, 23, []string{"none.json"}},
		{"strict without test", []string{"-strict", "-c", good}, 2, []string{"-strict is only for -test"}},
		{"strict with dump", []string{"-test", "-dump", "-strict", "-c", typo}, 2, []string{"-strict is only for -test"}},
		{"argument", []string{"-test", good}, 2, []string{"unexpected argument"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := append([]string{"-test.run=^TestRunTestFlag$", "--", "run"}, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "XRAY_TEST_RUN_TEST_FLAG=1")
			cmd.Stdin = strings.NewReader(`{"outbounds": [{"protocol": "freedom", "setings": {}}]}`)
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.code {
				t.Fatalf("exit code = %d, want %d\n%s", code, tc.code, output)
			}
			if ok := strings.Contains(string(output), "Configuration OK."); ok != (tc.code == 0) {
				t.Errorf("unexpected output: %s", output)
			}
			for _, want := range tc.output {
				if !strings.Contains(string(output), want) {
					t.Errorf("output misses %q:\n%s", want, output)
				}
			}
			if tc.output == nil && strings.Contains(string(output), "field \"") {
				t.Errorf("unexpected output: %s", output)
			}
		})
	}
}
