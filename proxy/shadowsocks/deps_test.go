package shadowsocks_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/shadowsocks"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	ctx := context.Background()
	if _, err := shadowsocks.NewServer(ctx, &shadowsocks.ServerConfig{}, shadowsocks.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("inbound without a policy manager: %v", err)
	}
	if _, err := shadowsocks.NewClient(ctx, &shadowsocks.ClientConfig{}, shadowsocks.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("outbound without a policy manager: %v", err)
	}
}
