package tailscale_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/tailscale"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	if _, err := tailscale.New(context.Background(), &tailscale.Config{}, tailscale.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("built without a policy manager: %v", err)
	}
}
