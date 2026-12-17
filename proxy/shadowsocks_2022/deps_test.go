package shadowsocks_2022_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
)

func TestMissingPolicyIsAnError(t *testing.T) {
	ctx := context.Background()
	if _, err := shadowsocks_2022.NewServer(ctx, &shadowsocks_2022.ServerConfig{}, shadowsocks_2022.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("inbound without a policy manager: %v", err)
	}
	if _, err := shadowsocks_2022.NewClient(ctx, &shadowsocks_2022.ClientConfig{}, shadowsocks_2022.Deps{}); err == nil || !strings.Contains(err.Error(), "policy manager") {
		t.Fatalf("outbound without a policy manager: %v", err)
	}
}
