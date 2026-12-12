package scenarios

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	transtcp "github.com/xtls/xray-core/transport/internet/tcp"
	"golang.org/x/sync/errgroup"
)

// echoTLSServer serves an HTTPS endpoint that echoes the request body back. It
// reads the whole body before it answers, so that the request and the response
// do not stream past each other and the test measures the tunnel alone.
func echoTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Log("echo read:", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(body); err != nil {
			t.Log("echo write:", err)
		}
	}))
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// TestVlessXtlsVisionDirectCopy tunnels a real TLS session through
// VLESS + XTLS Vision + REALITY so that Vision recognises TLS 1.3, sends
// CommandPaddingDirect and switches both directions to direct copy, then checks
// that every byte survives. The other Vision tests move random bytes, which
// Vision never takes for TLS, so none of them reaches this path.
func TestVlessXtlsVisionDirectCopy(t *testing.T) {
	t.Parallel()
	echo := echoTLSServer(t)
	echoHost, echoPort, err := gonet.SplitHostPort(echo.Listener.Addr().String())
	common.Must(err)
	destAddr := net.ParseAddress(echoHost)
	destPort, err := net.PortFromString(echoPort)
	common.Must(err)

	target := realityTarget(t)
	const serverName = "example.com"

	userID := protocol.NewID(uuid.New())
	serverPort := pickPort(t)
	privateKey, _ := base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")
	publicKey, _ := base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")
	shortIds := make([][]byte, 1)
	shortIds[0] = make([]byte, 8)
	hex.Decode(shortIds[0], []byte("0123456789abcdef"))

	serverConfig := &core.Config{
		App: []any{
			serial.ToTypedMessage(&log.Config{
				ErrorLogLevel: clog.Severity_Warning,
				ErrorLogType:  log.LogType_Console,
			}),
		},
		Inbound: []*core.InboundHandlerConfig{
			{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(serverPort)}},
					Listen:   net.NewIPOrDomain(net.LocalHostIP),
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "tcp",
						SecurityType: serial.NameOf(&reality.Config{}),
						SecuritySettings: []any{
							serial.ToTypedMessage(&reality.Config{
								Dest:        target,
								ServerNames: []string{serverName},
								PrivateKey:  privateKey,
								ShortIds:    shortIds,
								Type:        "tcp",
							}),
						},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&inbound.Config{
					Users: []*protocol.User{
						{
							Account: serial.ToTypedMessage(&vless.Account{
								Id:   userID.String(),
								Flow: vless.XRV,
							}),
						},
					},
				}),
			},
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			},
		},
	}

	clientPort := pickPort(t)
	clientConfig := &core.Config{
		App: []any{
			serial.ToTypedMessage(&log.Config{
				ErrorLogLevel: clog.Severity_Warning,
				ErrorLogType:  log.LogType_Console,
			}),
		},
		Inbound: []*core.InboundHandlerConfig{
			{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(clientPort)}},
					Listen:   net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
					RewriteAddress:  net.NewIPOrDomain(destAddr),
					RewritePort:     uint32(destPort),
					AllowedNetworks: []net.Network{net.Network_TCP},
				}),
			},
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&outbound.Config{
					Vnext: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(net.LocalHostIP),
						Port:    uint32(serverPort),
						User: &protocol.User{
							Account: serial.ToTypedMessage(&vless.Account{
								Id:   userID.String(),
								Flow: vless.XRV,
							}),
						},
					},
				}),
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "tcp",
						TransportSettings: []*internet.TransportConfig{
							{
								ProtocolName: "tcp",
								Settings:     serial.ToTypedMessage(&transtcp.Config{}),
							},
						},
						SecurityType: serial.NameOf(&reality.Config{}),
						SecuritySettings: []any{
							serial.ToTypedMessage(&reality.Config{
								Fingerprint: "chrome",
								ServerName:  serverName,
								PublicKey:   publicKey,
								ShortId:     shortIds[0],
								SpiderX:     "/",
							}),
						},
					},
				}),
			},
		},
	}

	servers, err := InitializeServerConfigs(serverConfig, clientConfig)
	common.Must(err)
	defer CloseAllServers(servers)

	dial := func(ctx context.Context, network, addr string) (gonet.Conn, error) {
		var d gonet.Dialer
		return d.DialContext(ctx, "tcp", net.TCPDestination(net.LocalHostIP, clientPort).NetAddr())
	}

	var errg errgroup.Group
	for range 3 {
		errg.Go(func() error {
			tr := &http.Transport{
				DialContext:     dial,
				TLSClientConfig: &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 60 * time.Second}

			for round := range 4 {
				payload := make([]byte, 256*1024)
				for i := range payload {
					payload[i] = byte(i*7 + round)
				}
				resp, err := client.Post("https://"+serverName+"/echo", "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					return err
				}
				got, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					return err
				}
				if !bytes.Equal(got, payload) {
					at := -1
					for i := range min(len(got), len(payload)) {
						if got[i] != payload[i] {
							at = i
							break
						}
					}
					return fmt.Errorf("round %d: echo mismatch, sent %d got %d, first diff at %d", round, len(payload), len(got), at)
				}
			}
			return nil
		})
	}
	if err := errg.Wait(); err != nil {
		t.Fatal(err)
	}
}
