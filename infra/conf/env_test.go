package conf

import (
	"encoding/json"
	"os"
	"testing"
)

func TestRootEnvAppliesArbitraryValues(t *testing.T) {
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
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}

	if got := os.Getenv(valueKey); got != "configured" {
		t.Fatalf("env %q = %q, want %q", valueKey, got, "configured")
	}
	if got := os.Getenv(emptyKey); got != "" {
		t.Fatalf("env %q = %q, want empty", emptyKey, got)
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
