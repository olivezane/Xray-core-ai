package dns_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	. "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// TestFakeDNSServerNeedsAPool pins that a "fakedns" name server without a fake
// DNS pool fails the start of the instance with a message that says what to add.
func TestFakeDNSServerNeedsAPool(t *testing.T) {
	_, err := core.New(&core.Config{
		App: []any{
			&Config{
				NameServer: []*NameServer{{
					Address: &net.Endpoint{
						Network: net.Network_UDP,
						Address: net.NewIPOrDomain(net.DomainAddress("fakedns")),
						Port:    53,
					},
				}},
			},
			&dispatcher.Config{},
			&proxyman.OutboundConfig{},
		},
	})
	if err == nil {
		t.Fatal("an instance with a fakedns name server and no fake DNS pool was created")
	}
	if !strings.Contains(err.Error(), "fake DNS pool") {
		t.Fatalf("error does not name the missing pool: %v", err)
	}
}
