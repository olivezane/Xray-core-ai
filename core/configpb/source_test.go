package configpb

import "testing"

func TestConfigSourceString(t *testing.T) {
	if got := (&ConfigSource{Name: "config.json", Format: "json"}).String(); got != "config.json (json)" {
		t.Errorf("String() = %q", got)
	}
	if got := (&ConfigSource{Name: "config.json"}).String(); got != "config.json" {
		t.Errorf("String() without format = %q", got)
	}
}
