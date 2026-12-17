package inbound_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/vmess/inbound"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	if _, err := inbound.New(context.Background(), &inbound.Config{}, inbound.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("built without a policy manager: %v", err)
	}
}
