package utils_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/utils"
)

// h2Listener serves HTTP/2 with prior knowledge. With a TLS config it does
// the handshake itself and hides the *tls.Conn, so ALPN plays no part.
type h2Listener struct {
	net.Listener
	config *tls.Config
}

func (l h2Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || l.config == nil {
			return c, err
		}
		tc := tls.Server(c, l.config)
		if err := tc.Handshake(); err != nil {
			c.Close()
			continue
		}
		return struct{ net.Conn }{tc}, nil
	}
}

func startH2Server(t *testing.T, config *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, r.Proto)
		}),
		Protocols: new(http.Protocols),
	}
	srv.Protocols.SetUnencryptedHTTP2(true)
	go srv.Serve(h2Listener{ln, config})
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func getProto(t *testing.T, client *http.Client, url string) string {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Error(err)
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

func TestH2TransportSharesConcurrentDials(t *testing.T) {
	addr := startH2Server(t, nil)
	var dials atomic.Int32
	tr := &utils.H2Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			time.Sleep(100 * time.Millisecond) // keep the first dial open while the others arrive
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if proto := getProto(t, client, "https://"+addr+"/"); proto != "" && proto != "HTTP/2.0" {
				t.Errorf("went over %s", proto)
			}
		})
	}
	wg.Wait()
	if n := dials.Load(); n != 1 {
		t.Errorf("10 concurrent requests dialed %d times, want 1", n)
	}
}

func TestH2TransportIgnoresALPN(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	addr := startH2Server(t, &tls.Config{Certificates: []tls.Certificate{pair}})

	tr := &utils.H2Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// No NextProtos and no handshake yet: net/http's own Transport would
			// handshake, see no "h2" and fall back to HTTP/1.1.
			return tls.Client(c, &tls.Config{InsecureSkipVerify: true}), nil
		},
	}
	defer tr.CloseIdleConnections()
	if proto := getProto(t, &http.Client{Transport: tr}, "https://"+addr+"/"); proto != "HTTP/2.0" {
		t.Errorf("went over %q, want HTTP/2.0", proto)
	}
}

func TestH2TransportRefusesHTTP(t *testing.T) {
	tr := &utils.H2Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("dialed for an http URL")
			return nil, io.EOF
		},
	}
	_, err := (&http.Client{Transport: tr}).Get("http://127.0.0.1:1/")
	if err == nil || !strings.Contains(err.Error(), "unencrypted HTTP/2 not enabled") {
		t.Errorf("got %v, want the unencrypted HTTP/2 error", err)
	}
}
