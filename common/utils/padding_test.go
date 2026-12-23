package utils

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/http2/httpcommon"
	xhttp2 "golang.org/x/net/http2"
)

type rejectPaddedTransport struct {
	calls int
	body  string
}

func (t *rejectPaddedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.calls++
	if req.Header.Get("X-Padding") != "" {
		req.Body.Close()
		return nil, httpcommon.ErrRequestHeaderListSize
	}
	b, _ := io.ReadAll(req.Body)
	t.body = string(b)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDoWithH2PaddingRetriesUnpadded(t *testing.T) {
	rt := &rejectPaddedTransport{}
	// Timeout makes http.Client wrap req.Body, exercising the replay path for real.
	client := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	req, err := http.NewRequest("POST", "https://doh/dns-query", bytes.NewBufferString("dns-query-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	SetH2Padding(req.Header)

	resp, err := DoWithH2Padding(client, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if rt.calls != 2 {
		t.Errorf("want 2 attempts, got %d", rt.calls)
	}
	if rt.body != "dns-query-bytes" {
		t.Errorf("body not replayed: %q", rt.body)
	}
	if req.Header.Get("X-Padding") != "" {
		t.Error("X-Padding not dropped")
	}
}

func TestDoWithH2PaddingNoRetryOnOtherErrors(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("boom")
	})}
	req, _ := http.NewRequest("POST", "https://doh/dns-query", strings.NewReader("x"))
	SetH2Padding(req.Header)
	_, err := DoWithH2Padding(client, req)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("want boom, got %v", err)
	}
	if calls != 1 {
		t.Errorf("want 1 attempt, got %d", calls)
	}
}

func TestDoWithH2PaddingNoRetryWithoutGetBody(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, httpcommon.ErrRequestHeaderListSize
	})}
	req, _ := http.NewRequest("POST", "https://doh/dns-query", io.NopCloser(strings.NewReader("x")))
	req.GetBody = nil // streamed body cannot be replayed
	SetH2Padding(req.Header)
	_, err := DoWithH2Padding(client, req)
	if err == nil || !errors.Is(err, httpcommon.ErrRequestHeaderListSize) {
		t.Fatalf("want the header-list error, got %v", err)
	}
	if calls != 1 {
		t.Errorf("want 1 attempt, got %d", calls)
	}
}

// TestDoWithH2PaddingTransport runs the retry against the transport DoH uses and
// a server that advertises a small SETTINGS_MAX_HEADER_LIST_SIZE.
func TestDoWithH2PaddingTransport(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		(&xhttp2.Server{}).ServeConn(conn, &xhttp2.ServeConnOpts{
			BaseConfig: &http.Server{MaxHeaderBytes: 1024},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Got-Padding", r.Header.Get("X-Padding"))
				io.Copy(w, r.Body)
			}),
		})
	}()

	transport := &http2.Transport{
		Browser:   http2.Chromium,
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *gotls.Config) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	// The first request makes sure the settings of the server have arrived.
	for _, padding := range []string{"short", strings.Repeat("X", 4096)} {
		req, err := http.NewRequest("POST", "http://"+ln.Addr().String()+"/dns-query", strings.NewReader("dns-query-bytes"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Padding", padding)
		resp, err := DoWithH2Padding(client, req)
		if err != nil {
			t.Fatalf("padding of %d bytes: %v", len(padding), err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "dns-query-bytes" {
			t.Fatalf("padding of %d bytes: body %q, %v", len(padding), body, err)
		}
		want := padding
		if len(padding) > 1024 {
			want = ""
		}
		if got := resp.Header.Get("Got-Padding"); got != want {
			t.Errorf("the server got %d bytes of padding, want %d", len(got), len(want))
		}
	}
}

func TestSetH2PaddingFitsOpenDNS(t *testing.T) {
	// doh.opendns.com advertises 2048 bytes. Encode what DoH sends, so that a
	// change to the browser headers is counted as well.
	for range 1000 {
		req, err := http.NewRequest("POST", "https://doh.opendns.com/dns-query", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		TryDefaultHeadersWith(req.Header, "fetch")
		SetH2Padding(req.Header)
		if _, err := httpcommon.EncodeHeaders(t.Context(), httpcommon.EncodeHeadersParam{
			Request: httpcommon.Request{
				URL: req.URL, Method: req.Method, Host: req.Host, Header: req.Header, ActualContentLength: 512,
			},
			AddGzipHeader:         true,
			PeerMaxHeaderListSize: 2048,
			Browser:               httpcommon.Chromium,
		}, func(string, string) {}); err != nil {
			t.Fatalf("%d bytes of padding: %v", len(req.Header.Get("X-Padding")), err)
		}
	}
}
