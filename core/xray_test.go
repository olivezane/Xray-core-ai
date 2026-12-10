package core_test

import (
	"os"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	. "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/features/routing"
	all "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

func TestFeatureFindsByInterface(t *testing.T) {
	instance := new(Instance)
	client := localdns.New()
	if err := instance.AddFeature(client); err != nil {
		t.Fatal(err)
	}

	got, ok := Feature[dns.Client](instance)
	if !ok || got != dns.Client(client) {
		t.Fatalf("Feature[dns.Client] = %v, %v; want the local DNS client", got, ok)
	}
	if _, err := RequireFeature[dns.Client](instance); err != nil {
		t.Fatal(err)
	}
	if _, ok := Feature[routing.Router](instance); ok {
		t.Fatal("Feature[routing.Router] found a router the instance does not have")
	}
	if _, err := RequireFeature[routing.Router](instance); err == nil || !strings.Contains(err.Error(), "routing.Router") {
		t.Fatalf("RequireFeature[routing.Router] error = %v, want one naming routing.Router", err)
	}
}

func TestXrayClose(t *testing.T) {
	port := tcp.PickPort()

	userID := uuid.New()
	config := &Config{
		App: []any{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Inbound: []*InboundHandlerConfig{
			{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{
						Range: []*net.PortRange{net.SinglePortRange(port)},
					},
					Listen: net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
					RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
					RewritePort:     uint32(0),
					AllowedNetworks: []net.Network{net.Network_TCP},
				}),
			},
		},
		Outbound: []*OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&outbound.Config{
					Receiver: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(net.LocalHostIP),
						Port:    uint32(0),
						User: &protocol.User{
							Account: serial.ToTypedMessage(&vmess.Account{
								Id: userID.String(),
							}),
						},
					},
				}),
			},
		},
	}

	server, err := New(config)
	common.Must(err)
	server.Close()
}

func TestMain(m *testing.M) {
	all.Wire()
	os.Exit(m.Run())
}
