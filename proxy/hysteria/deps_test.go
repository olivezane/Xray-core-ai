package hysteria_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/proxy/hysteria"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	ctx := context.Background()
	if _, err := hysteria.NewServer(ctx, &hysteria.ServerConfig{}, hysteria.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("inbound without a policy manager: %v", err)
	}
	if _, err := hysteria.NewClient(ctx, &hysteria.ClientConfig{}, hysteria.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("outbound without a policy manager: %v", err)
	}
}

func TestMissingHandlerIsAnError(t *testing.T) {
	ctx := context.Background()
	deps := hysteria.Deps{Policy: new(policy.Instance)}
	if _, err := hysteria.NewServer(ctx, &hysteria.ServerConfig{}, deps); err == nil || !strings.Contains(err.Error(), "inbound handler") {
		t.Fatalf("inbound without a handler: %v", err)
	}
	if _, err := hysteria.NewClient(ctx, &hysteria.ClientConfig{}, deps); err == nil || !strings.Contains(err.Error(), "outbound handler") {
		t.Fatalf("outbound without a handler: %v", err)
	}
}
