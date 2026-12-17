package browser_dialer

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func serving(addr string) bool {
	client := http.Client{Timeout: 200 * time.Millisecond}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if resp, err := client.Get("http://" + addr + "/"); err == nil {
			resp.Body.Close()
			return true
		}
	}
	return false
}

func TestServerRunsOnlyWhileAnInstanceHoldsIt(t *testing.T) {
	addr := freeAddr(t)
	t.Setenv(platform.BrowserDialerAddress, addr)
	t.Cleanup(func() {
		mu.Lock()
		users, reloaded, configuredAddr = 0, false, ""
		serveLocked("")
		mu.Unlock()
	})

	// Creating an instance reloads the environment: that alone must not
	// start the server, so that checking a config listens on nothing.
	if err := platform.ReloadEnvSettings(); err != nil {
		t.Fatal(err)
	}
	if HasBrowserDialer() {
		t.Fatal("reloading the environment started the browser dialer")
	}

	Acquire()
	Acquire()
	if !HasBrowserDialer() || !serving(addr) {
		t.Fatal("the browser dialer does not serve while held")
	}
	Release()
	if !HasBrowserDialer() {
		t.Fatal("the server stopped while an instance still holds it")
	}
	Release()
	if HasBrowserDialer() {
		t.Fatal("the server still runs after the last Release")
	}
	if _, err := dialTask(task{Method: "GET"}); err == nil {
		t.Fatal("dialing without a server did not fail")
	}
}
