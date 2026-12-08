package scenarios

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/testing/servers/tcp"
	xproxy "golang.org/x/net/proxy"
)

// restClient calls the HTTP API of a test instance.
type restClient struct {
	t      *testing.T
	base   string
	secret string
}

func (c *restClient) call(method, path, body string) (int, []byte) {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp.StatusCode, raw
}

// expect calls the API, checks the status and decodes the body into out.
func (c *restClient) expect(method, path, body string, status int, out any) {
	c.t.Helper()
	got, raw := c.call(method, path, body)
	if got != status {
		c.t.Fatalf("%s %s: status %d, want %d: %s", method, path, got, status, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
}

func TestRESTAPI(t *testing.T) {
	apiPort, socksPort := tcp.PickPort(), tcp.PickPort()
	config, err := serial.LoadJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"log": {"loglevel": "info"},
		"api": {"listen": "127.0.0.1:%d", "secret": "s3cret"},
		"dns": {"hosts": {"example.test": "10.9.8.7"}},
		"inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": %d, "settings": {"udp": false}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
		"routing": {
			"rules": [
				{"ruleTag": "no-ads", "domain": ["domain:blocked.test"], "outboundTag": "block"},
				{"ruleTag": "via-lb", "domain": ["domain:lb.test"], "balancerTag": "lb"}
			],
			"balancers": [{"tag": "lb", "selector": ["dir"]}]
		}
	}`, apiPort, socksPort)))
	if err != nil {
		t.Fatal(err)
	}
	servers, err := InitializeServerConfigs(config)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAllServers(servers)

	base := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	api := &restClient{t: t, base: base, secret: "s3cret"}

	t.Run("auth and cors", func(t *testing.T) {
		anonymous := &restClient{t: t, base: base}
		if status, _ := anonymous.call("GET", "/version", ""); status != http.StatusUnauthorized {
			t.Errorf("no secret: status %d, want 401", status)
		}
		if status, _ := anonymous.call("GET", "/version?token=s3cret", ""); status != http.StatusOK {
			t.Errorf("?token: status %d, want 200", status)
		}
		req, _ := http.NewRequest(http.MethodOptions, base+"/connections", nil)
		req.Header.Set("Origin", "http://dashboard.example")
		req.Header.Set("Access-Control-Request-Method", "DELETE")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "http://dashboard.example" {
			t.Errorf("preflight: status %d, allow-origin %q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
		}
		api.expect("GET", "/debug/vars", "", http.StatusOK, nil)
	})

	t.Run("index and version", func(t *testing.T) {
		var index struct{ Routes []string }
		api.expect("GET", "/", "", http.StatusOK, &index)
		if !slices.Contains(index.Routes, "DELETE /connections/{id}") {
			t.Errorf("index lacks the connection routes: %v", index.Routes)
		}
		var version struct{ Version string }
		api.expect("GET", "/version", "", http.StatusOK, &version)
		if version.Version == "" {
			t.Error("no version")
		}
	})

	t.Run("connections", func(t *testing.T) {
		echo := tcp.Server{MsgProcessor: xor}
		dest, err := echo.Start()
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()

		dialer, err := xproxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, xproxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialer.Dial("tcp", dest.NetAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		payload := []byte("hello through the api")
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := readFrom2(conn, 5*time.Second, len(payload)); err != nil {
			t.Fatal(err)
		}

		type connection struct {
			ID                 uint64
			Inbound, Outbound  string
			Upload, Download   int64
			Target, Host, Rule string
		}
		var view struct {
			UploadTotal int64
			Connections []connection
		}
		api.expect("GET", "/connections?inbound=socks-in", "", http.StatusOK, &view)
		if len(view.Connections) != 1 {
			t.Fatalf("connections: %+v, want the one open", view.Connections)
		}
		c := view.Connections[0]
		if c.Outbound != "direct" || c.Target != dest.NetAddr() || c.Upload < int64(len(payload)) || c.Download < int64(len(payload)) {
			t.Errorf("connection: %+v", c)
		}

		var traffic struct{ UpTotal, Connections int64 }
		api.expect("GET", "/traffic", "", http.StatusOK, &traffic)
		if traffic.UpTotal < int64(len(payload)) || traffic.Connections != 1 {
			t.Errorf("traffic: %+v", traffic)
		}

		api.expect("DELETE", fmt.Sprintf("/connections/%d", c.ID), "", http.StatusNoContent, nil)
		api.expect("DELETE", fmt.Sprintf("/connections/%d", c.ID+1000), "", http.StatusNotFound, nil)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 16)); err == nil {
			t.Error("the connection survived its deletion")
		} else if strings.Contains(err.Error(), "timeout") {
			t.Error("the connection was not closed")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			api.expect("GET", "/connections", "", http.StatusOK, &view)
			if len(view.Connections) == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("a closed connection is still listed: %+v", view.Connections)
			}
			time.Sleep(50 * time.Millisecond)
		}

		var logs []struct{ Level, Message string }
		api.expect("GET", "/logs", "", http.StatusOK, &logs)
		if len(logs) == 0 {
			t.Error("no log lines kept")
		}
	})

	t.Run("streams", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, base+"/traffic?watch&interval=100", nil)
		req.Header.Set("Authorization", "Bearer s3cret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
			t.Errorf("content type %q", ct)
		}
		lines := bufio.NewScanner(resp.Body)
		for range 2 {
			if !lines.Scan() {
				t.Fatal("the stream ended early: ", lines.Err())
			}
			var v map[string]any
			if err := json.Unmarshal(lines.Bytes(), &v); err != nil || v["upTotal"] == nil {
				t.Errorf("line %q: %v", lines.Text(), err)
			}
		}
		resp.Body.Close()

		ws, _, err := websocket.DefaultDialer.Dial(fmt.Sprintf("ws://127.0.0.1:%d/connections?token=s3cret", apiPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close()
		var snapshot struct{ Connections []any }
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := ws.ReadJSON(&snapshot); err != nil {
			t.Fatal(err)
		}
		if snapshot.Connections == nil {
			t.Error("the WebSocket message is not a connections snapshot")
		}
	})

	t.Run("outbounds", func(t *testing.T) {
		api.expect("POST", "/outbounds", `{"tag": "direct2", "protocol": "freedom"}`, http.StatusCreated, nil)
		api.expect("POST", "/outbounds", `{"tag": "direct2", "protocol": "freedom"}`, http.StatusConflict, nil)
		api.expect("POST", "/outbounds", `{"tag": "x", "protocol": "nope"}`, http.StatusBadRequest, nil)

		var list []struct {
			Tag, Protocol string
			Default       bool
		}
		api.expect("GET", "/outbounds", "", http.StatusOK, &list)
		if len(list) != 3 || list[0].Tag != "direct" || !list[0].Default || list[1].Tag != "block" || list[2].Tag != "direct2" || list[2].Protocol != "freedom" {
			t.Errorf("outbounds: %+v", list)
		}

		api.expect("PUT", "/outbounds/direct2", `{"protocol": "dns"}`, http.StatusOK, nil)
		var one struct{ Protocol string }
		api.expect("GET", "/outbounds/direct2", "", http.StatusOK, &one)
		if one.Protocol != "dns" {
			t.Errorf("replaced outbound: %+v", one)
		}
		api.expect("DELETE", "/outbounds/direct2", "", http.StatusNoContent, nil)
		api.expect("GET", "/outbounds/direct2", "", http.StatusNotFound, nil)

		probeTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer probeTarget.Close()
		var delay struct{ Delay *int64 }
		api.expect("GET", "/outbounds/direct/delay?timeout=3000&url="+probeTarget.URL, "", http.StatusOK, &delay)
		if delay.Delay == nil {
			t.Error("no delay")
		}
		api.expect("GET", "/outbounds/block/delay?timeout=1000&url="+probeTarget.URL, "", http.StatusBadGateway, nil)
	})

	t.Run("routing", func(t *testing.T) {
		var rules []struct {
			Index                int
			RuleTag, OutboundTag string
			BalancerTag, Match   string
		}
		api.expect("GET", "/rules", "", http.StatusOK, &rules)
		if len(rules) != 2 || rules[0].RuleTag != "no-ads" || !strings.Contains(rules[0].Match, "domain:blocked.test") || rules[1].BalancerTag != "lb" {
			t.Fatalf("rules: %+v", rules)
		}

		var route struct {
			Outbound, Balancer string
			Default            bool
			Rule               struct{ RuleTag string }
		}
		api.expect("GET", "/route?target=ads.blocked.test", "", http.StatusOK, &route)
		if route.Outbound != "block" || route.Rule.RuleTag != "no-ads" {
			t.Errorf("route to blocked.test: %+v", route)
		}
		route = struct {
			Outbound, Balancer string
			Default            bool
			Rule               struct{ RuleTag string }
		}{}
		api.expect("GET", "/route?target=www.lb.test:80", "", http.StatusOK, &route)
		if route.Outbound != "direct" || route.Balancer != "lb" {
			t.Errorf("route through the balancer: %+v", route)
		}

		api.expect("POST", "/rules", `{"ruleTag": "added", "domain": ["domain:new.test"], "outboundTag": "block"}`, http.StatusOK, &rules)
		if len(rules) != 3 || rules[2].RuleTag != "added" {
			t.Errorf("rules after POST: %+v", rules)
		}
		route.Rule.RuleTag = ""
		api.expect("GET", "/route?target=new.test", "", http.StatusOK, &route)
		if route.Rule.RuleTag != "added" {
			t.Errorf("the added rule does not route: %+v", route)
		}
		api.expect("DELETE", "/rules/added", "", http.StatusNoContent, nil)
		api.expect("DELETE", "/rules/added", "", http.StatusNotFound, nil)
		route.Default = false
		api.expect("GET", "/route?target=new.test", "", http.StatusOK, &route)
		if !route.Default || route.Outbound != "direct" {
			t.Errorf("route after the rule is gone: %+v", route)
		}

		var balancer struct {
			Members  []string
			Override string
			Strategy string
		}
		api.expect("GET", "/balancers/lb", "", http.StatusOK, &balancer)
		if len(balancer.Members) != 1 || balancer.Members[0] != "direct" || balancer.Strategy != "random" {
			t.Errorf("balancer: %+v", balancer)
		}
		api.expect("PUT", "/balancers/lb/override", `{"outbound": "nope"}`, http.StatusNotFound, nil)
		api.expect("PUT", "/balancers/lb/override", `{"outbound": "block"}`, http.StatusOK, nil)
		api.expect("GET", "/route?target=lb.test", "", http.StatusOK, &route)
		if route.Outbound != "block" {
			t.Errorf("the override does not route: %+v", route)
		}
		api.expect("DELETE", "/balancers/lb/override", "", http.StatusNoContent, nil)
		api.expect("GET", "/balancers/lb", "", http.StatusOK, &balancer)
		if balancer.Override != "" {
			t.Errorf("override after DELETE: %q", balancer.Override)
		}
	})

	t.Run("inbounds and users", func(t *testing.T) {
		vlessPort := tcp.PickPort()
		first, second := uuid.New(), uuid.New()
		api.expect("POST", "/inbounds", fmt.Sprintf(`{"inbounds": [{
			"tag": "vless-in", "protocol": "vless", "listen": "127.0.0.1", "port": %d,
			"settings": {"clients": [{"id": %q, "email": "first@test"}], "decryption": "none"}
		}]}`, vlessPort, first.String()), http.StatusCreated, nil)

		var inbound struct {
			Protocol, Port string
			Users          *int64
		}
		api.expect("GET", "/inbounds/vless-in", "", http.StatusOK, &inbound)
		if inbound.Protocol != "vless" || inbound.Users == nil || *inbound.Users != 1 || inbound.Port != fmt.Sprint(vlessPort) {
			t.Errorf("inbound: %+v", inbound)
		}

		api.expect("POST", "/inbounds/vless-in/users", fmt.Sprintf(`{"id": %q, "email": "second@test"}`, second.String()), http.StatusCreated, nil)
		api.expect("POST", "/inbounds/vless-in/users", fmt.Sprintf(`{"id": %q, "email": "second@test"}`, second.String()), http.StatusConflict, nil)
		api.expect("POST", "/inbounds/vless-in/users", `{"email": "nobody@test"}`, http.StatusBadRequest, nil)
		var users []struct{ Email string }
		api.expect("GET", "/inbounds/vless-in/users", "", http.StatusOK, &users)
		if len(users) != 2 || users[0].Email != "first@test" || users[1].Email != "second@test" {
			t.Errorf("users: %+v", users)
		}
		api.expect("DELETE", "/inbounds/vless-in/users/second@test", "", http.StatusOK, nil)
		api.expect("GET", "/inbounds/vless-in/users/second@test", "", http.StatusNotFound, nil)
		api.expect("GET", "/inbounds/socks-in/users", "", http.StatusBadRequest, nil)

		api.expect("DELETE", "/inbounds/vless-in", "", http.StatusNoContent, nil)
		api.expect("GET", "/inbounds/vless-in", "", http.StatusNotFound, nil)
	})

	t.Run("dns and stats", func(t *testing.T) {
		var answer struct{ IPs []string }
		api.expect("GET", "/dns?name=example.test&type=A", "", http.StatusOK, &answer)
		if !slices.Contains(answer.IPs, "10.9.8.7") {
			t.Errorf("dns: %+v", answer)
		}
		api.expect("GET", "/stats", "", http.StatusOK, nil)
		api.expect("POST", "/stats/reset", "", http.StatusOK, nil)
		api.expect("GET", "/stats/online", "", http.StatusOK, nil)
	})
}
