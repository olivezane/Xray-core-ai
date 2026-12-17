package source

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPolicyExtensions(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	strict := Policy{Extensions: ConfigExtensions}
	for _, name := range []string{"a.json", "b.JSONC", "c.yaml", "d.yml", "e.toml", "f.pb", "g.protobuf"} {
		r, err := strict.Open(write(name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := readAll(t, r); got != name {
			t.Fatalf("%s: read %q", name, got)
		}
	}
	for _, name := range []string{"secret.txt", "noext", "conf.json.bak"} {
		path := write(name)
		if _, err := strict.Open(path); err == nil || !strings.Contains(err.Error(), "unsupported config file extension") {
			t.Errorf("%s: error = %v, want an extension error", name, err)
		}
		// Without a policy any file is read, as library callers always could.
		r, err := Policy{}.Open(path)
		if err != nil || readAll(t, r) != name {
			t.Errorf("%s: the empty policy refused it: %v", name, err)
		}
	}
	if _, err := strict.Open(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("opening a missing file succeeded")
	}
}

func TestDefaultPolicy(t *testing.T) {
	t.Cleanup(func() { SetDefaultPolicy(Policy{}) })
	path := filepath.Join(t.TempDir(), "config.txt")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err != nil {
		t.Fatalf("the default policy checks extensions: %v", err)
	}
	SetDefaultPolicy(Policy{Extensions: ConfigExtensions})
	if _, err := Open(path); err == nil {
		t.Fatal("Open ignored the policy that was set")
	}
}

func TestHTTPUnixToCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"http+unix:///run/x.sock/api": "/run/x.sock:/api",
		"http+unix:///run/x.sock":     "/run/x.sock",
	} {
		if got := httpUnixToCanonical(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}
