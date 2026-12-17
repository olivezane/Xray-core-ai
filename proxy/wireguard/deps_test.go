package wireguard_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/proxy/wireguard"
)

func TestMissingDepsAreErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := wireguard.NewClient(ctx, &wireguard.DeviceConfig{}, wireguard.Deps{Policy: new(policy.Instance)}); err == nil || !strings.Contains(err.Error(), "DNS client") {
		t.Fatalf("outbound without a DNS client: %v", err)
	}
	if _, err := wireguard.NewServer(ctx, &wireguard.DeviceConfig{}, wireguard.Deps{Policy: new(policy.Instance)}); err == nil || !strings.Contains(err.Error(), "dispatcher") {
		t.Fatalf("inbound without a dispatcher: %v", err)
	}
	if _, err := wireguard.NewServer(ctx, &wireguard.DeviceConfig{}, wireguard.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("inbound without a policy manager: %v", err)
	}
}
