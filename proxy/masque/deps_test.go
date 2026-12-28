package masque_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/proxy/masque"
)

func TestMissingDepsAreErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := masque.NewServer(ctx, &masque.ServerConfig{}, masque.Deps{}); err == nil || !strings.Contains(err.Error(), "dispatcher") {
		t.Fatalf("inbound without a dispatcher: %v", err)
	}
	if _, err := masque.NewClient(ctx, &masque.ClientConfig{}, masque.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("outbound without a policy manager: %v", err)
	}
}

func TestMissingHandlerIsAnError(t *testing.T) {
	ctx := context.Background()
	deps := masque.Deps{Policy: new(policy.Instance)}
	if _, err := masque.NewClient(ctx, &masque.ClientConfig{}, deps); err == nil || !strings.Contains(err.Error(), "outbound handler") {
		t.Fatalf("outbound without a handler: %v", err)
	}
}
