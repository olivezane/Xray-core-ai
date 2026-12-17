package trojan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/trojan"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	ctx := context.Background()
	if _, err := trojan.NewServer(ctx, &trojan.ServerConfig{}, trojan.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("inbound without a policy manager: %v", err)
	}
	if _, err := trojan.NewClient(ctx, &trojan.ClientConfig{}, trojan.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("outbound without a policy manager: %v", err)
	}
}
