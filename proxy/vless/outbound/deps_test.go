package outbound_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/vless/outbound"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	if _, err := outbound.New(context.Background(), &outbound.Config{}, outbound.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("built without a policy manager: %v", err)
	}
}
