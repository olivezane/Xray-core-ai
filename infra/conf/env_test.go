package conf

import (
	"encoding/json"
	"os"
	"testing"
)

// Building records the env settings in the built config, for the instance to
// apply, and leaves the process environment as it was.
func TestRootEnvIsRecordedNotLeftInProcess(t *testing.T) {
	const (
		valueKey = "XRAY_TEST_CONFIG_ENV"
		emptyKey = "XRAY_TEST_CONFIG_EMPTY"
	)
	t.Setenv(valueKey, "before")
	t.Setenv(emptyKey, "before")

	config := new(Config)
	if err := json.Unmarshal([]byte(`{
		"env": {
			"XRAY_TEST_CONFIG_ENV": "configured",
			"XRAY_TEST_CONFIG_EMPTY": ""
		}
	}`), config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{valueKey, emptyKey} {
		if got := os.Getenv(key); got != "before" {
			t.Fatalf("env %q = %q after Build, want it unchanged", key, got)
		}
	}
	if built.Env[valueKey] != "configured" {
		t.Fatalf("built Env[%q] = %q, want %q", valueKey, built.Env[valueKey], "configured")
	}
	if got, ok := built.Env[emptyKey]; !ok || got != "" {
		t.Fatalf("built Env[%q] = %q (present %v), want present and empty", emptyKey, got, ok)
	}
}

// Variables a setting sets while building, such as the Hysteria debug flags
// of finalmask, are recorded as well.
func TestEnvSetWhileBuildingIsRecorded(t *testing.T) {
	const key = "XRAY_TEST_CONFIG_SET_BY_BUILD"
	t.Setenv(key, "")
	os.Unsetenv(key)
	config := new(Config)
	if err := json.Unmarshal([]byte(`{"env": {"`+key+`": "1"}}`), config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := os.LookupEnv(key); ok {
		t.Fatal("Build left a new variable set")
	}
	if built.Env[key] != "1" {
		t.Fatalf("built Env = %v", built.Env)
	}
}

func TestEnvConfigOverride(t *testing.T) {
	base := EnvConfig{
		"ONE": "one",
		"TWO": "old",
	}
	override := EnvConfig{
		"TWO":   "new",
		"THREE": "three",
	}
	base.Override(override)

	want := map[string]string{
		"ONE":   "one",
		"TWO":   "new",
		"THREE": "three",
	}
	for key, value := range want {
		if got := base[key]; got != value {
			t.Fatalf("env %q = %q, want %q", key, got, value)
		}
	}
}

func TestRootEnvRolledBackWhenBuildFails(t *testing.T) {
	const (
		changedKey = "XRAY_TEST_CONFIG_ROLLBACK_CHANGED"
		emptyKey   = "XRAY_TEST_CONFIG_ROLLBACK_EMPTY"
		newKey     = "XRAY_TEST_CONFIG_ROLLBACK_NEW"
	)
	t.Setenv(changedKey, "before")
	t.Setenv(emptyKey, "")
	t.Setenv(newKey, "")
	os.Unsetenv(newKey) // t.Setenv restores it when the test ends.

	config := new(Config)
	if err := json.Unmarshal([]byte(`{
		"env": {
			"XRAY_TEST_CONFIG_ROLLBACK_CHANGED": "configured",
			"XRAY_TEST_CONFIG_ROLLBACK_EMPTY": "configured",
			"XRAY_TEST_CONFIG_ROLLBACK_NEW": "configured"
		},
		"inbounds": [{"protocol": "no-such-protocol", "port": 1}]
	}`), config); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(); err == nil {
		t.Fatal("building a config with an unknown protocol succeeded")
	}

	if got := os.Getenv(changedKey); got != "before" {
		t.Fatalf("env %q = %q after a failed build, want %q", changedKey, got, "before")
	}
	if got, ok := os.LookupEnv(emptyKey); !ok || got != "" {
		t.Fatalf("env %q = %q (set %v) after a failed build, want set and empty", emptyKey, got, ok)
	}
	if got, ok := os.LookupEnv(newKey); ok {
		t.Fatalf("env %q = %q after a failed build, want unset", newKey, got)
	}
}
