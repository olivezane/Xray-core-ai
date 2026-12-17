package core_test

import (
	"os"
	"testing"

	core "github.com/xtls/xray-core/core"
)

// An instance sets its config's environment while it exists and puts the
// earlier values back when it closes.
func TestInstanceEnvLastsUntilClose(t *testing.T) {
	const (
		changed = "XRAY_TEST_INSTANCE_ENV_CHANGED"
		added   = "XRAY_TEST_INSTANCE_ENV_ADDED"
	)
	t.Setenv(changed, "before")
	t.Setenv(added, "")
	os.Unsetenv(added)

	config := listeningConfig(1)
	config.Env = map[string]string{changed: "instance", added: "new"}
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv(changed) != "instance" || os.Getenv(added) != "new" {
		t.Fatal("the instance did not set its environment")
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv(changed); got != "before" {
		t.Fatalf("%s = %q after Close, want %q", changed, got, "before")
	}
	if _, ok := os.LookupEnv(added); ok {
		t.Fatalf("%s is still set after Close", added)
	}
}

// An instance that cannot be created leaves no environment behind.
func TestFailedInstanceRestoresEnv(t *testing.T) {
	const key = "XRAY_TEST_INSTANCE_ENV_FAILED"
	t.Setenv(key, "before")
	config := listeningConfig(1)
	config.Env = map[string]string{key: "instance"}
	config.App = append(config.App, config.App[0]) // a duplicate app fails New
	if _, err := core.New(config); err == nil {
		t.Fatal("New accepted a duplicate app")
	}
	if got := os.Getenv(key); got != "before" {
		t.Fatalf("%s = %q after a failed New, want %q", key, got, "before")
	}
}
