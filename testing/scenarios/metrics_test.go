package scenarios

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/xtls/xray-core/app/commander"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

const expectedMessage = "goroutine profile: total"

// TestMetrics checks the debug endpoints the "api" block serves on its port next
// to gRPC. The port is a real one here, so this also covers the listener.
func TestMetrics(t *testing.T) {
	apiPort := tcp.PickPort()
	clientConfig := &core.Config{
		App: []any{
			serial.ToTypedMessage(&appstats.Config{}),
			serial.ToTypedMessage(&commander.Config{
				Listen: fmt.Sprintf("127.0.0.1:%d", apiPort),
			}),
		},
	}

	servers, err := InitializeServerConfigs(clientConfig)
	common.Must(err)
	defer CloseAllServers(servers)

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/debug/pprof/goroutine?debug=1", apiPort))
	common.Must(err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Error("unexpected pprof status code")
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) < len(expectedMessage) || string(body)[0:len(expectedMessage)] != expectedMessage {
		t.Error("unexpected response body from pprof handler")
	}

	resp2, err2 := http.Get(fmt.Sprintf("http://127.0.0.1:%d/debug/vars", apiPort))
	common.Must(err2)
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Error("unexpected expvars status code")
	}
	body2, err2 := io.ReadAll(resp2.Body)
	if err2 != nil {
		t.Fatal(err2)
	}
	var json2 map[string]interface{}
	if json.Unmarshal(body2, &json2) != nil {
		t.Error("unexpected response body from expvars handler")
	}
	if _, found := json2["stats"]; !found {
		t.Error("expvars body missing stats")
	}
}
