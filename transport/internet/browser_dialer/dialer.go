package browser_dialer

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/common/websocket"
)

//go:embed dialer.html
var webpage []byte

type task struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	Extra          any    `json:"extra,omitempty"`
	StreamResponse bool   `json:"streamResponse"`
}

var (
	conns       chan *websocket.Conn
	server      *http.Server
	currentAddr string
	// configuredAddr is the address set by the environment. The server runs
	// on it while an instance holds the dialer (Acquire), or after Reload.
	configuredAddr string
	users          int
	reloaded       bool
	mu             sync.Mutex
)

// Reload reads the address from the environment and runs the server on it
// now, as external projects using Xray as a Go module expect. Instances use
// Acquire and Release instead.
func Reload() {
	mu.Lock()
	defer mu.Unlock()
	configuredAddr = readAddress()
	reloaded = true
	serveLocked(configuredAddr)
}

// Acquire runs the server on the configured address for an instance that
// starts, until the matching Release.
func Acquire() {
	mu.Lock()
	defer mu.Unlock()
	users++
	serveLocked(configuredAddr)
}

// Release ends an instance's hold on the server, and stops the server when
// no instance holds it and Reload did not start it.
func Release() {
	mu.Lock()
	defer mu.Unlock()
	if users > 0 {
		users--
	}
	if users == 0 && !reloaded {
		serveLocked("")
	}
}

func readAddress() string {
	return platform.NewEnvFlag(platform.BrowserDialerAddress).GetValue(func() string { return "" })
}

// refreshAddress picks up a changed environment. A running server moves to
// the new address; none is started.
func refreshAddress() {
	mu.Lock()
	defer mu.Unlock()
	configuredAddr = readAddress()
	if server != nil || (configuredAddr == "" && conns != nil) {
		serveLocked(configuredAddr)
	}
}

// serveLocked runs the server on addr, or stops it if addr is empty.
func serveLocked(addr string) {
	if addr == currentAddr && (addr == "" || server != nil) {
		return
	}

	if server != nil {
		server.Close()
		server = nil
	}
	if conns != nil {
		for len(conns) > 0 {
			select {
			case c := <-conns:
				c.Close()
			default:
			}
		}
		conns = nil
	}
	currentAddr = addr
	if addr != "" {
		token := uuid.New()
		csrfToken := token.String()
		webpage := bytes.ReplaceAll(webpage, []byte("csrfToken"), []byte(csrfToken))
		pending := make(chan *websocket.Conn, 256)
		conns = pending
		server = &http.Server{
			Addr: addr,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/websocket" {
					if r.URL.Query().Get("token") == csrfToken {
						if conn, err := websocket.Upgrade(w, r, ""); err == nil {
							pending <- conn
						} else {
							errors.LogError(context.Background(), "Browser dialer http upgrade unexpected error")
						}
					}
				} else {
					w.Header().Set("Access-Control-Allow-Origin", "*")
					w.Write(webpage)
				}
			}),
		}
		go server.ListenAndServe()
	}
}

// HasBrowserDialer reports whether the server runs.
func HasBrowserDialer() bool {
	mu.Lock()
	defer mu.Unlock()
	return conns != nil
}

type webSocketExtra struct {
	Protocol string `json:"protocol,omitempty"`
}

func DialWS(uri string, ed []byte) (*websocket.Conn, error) {
	task := task{
		Method:         "WS",
		URL:            uri,
		StreamResponse: true,
	}

	task.Extra = webSocketExtra{
		Protocol: base64.RawURLEncoding.EncodeToString(ed),
	}

	return dialTask(task)
}

type httpExtra struct {
	Referrer string            `json:"referrer,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Cookies  map[string]string `json:"cookies,omitempty"`
}

func httpExtraFromHeadersAndCookies(headers http.Header, cookies []*http.Cookie) *httpExtra {
	if len(headers) == 0 {
		return nil
	}

	extra := httpExtra{}
	if referrer := headers.Get("Referer"); referrer != "" {
		extra.Referrer = referrer
		headers.Del("Referer")
	}

	if len(headers) > 0 {
		extra.Headers = make(map[string]string)
		for header := range headers {
			extra.Headers[header] = headers.Get(header)
		}
	}

	if len(cookies) > 0 {
		extra.Cookies = make(map[string]string)
		for _, cookie := range cookies {
			extra.Cookies[cookie.Name] = cookie.Value
		}
	}

	return &extra
}

func DialGet(uri string, headers http.Header, cookies []*http.Cookie) (*websocket.Conn, error) {
	task := task{
		Method:         "GET",
		URL:            uri,
		Extra:          httpExtraFromHeadersAndCookies(headers, cookies),
		StreamResponse: true,
	}

	return dialTask(task)
}

func DialPacket(method string, uri string, headers http.Header, cookies []*http.Cookie, payload []byte) error {
	return dialWithBody(method, uri, headers, cookies, payload)
}

func dialWithBody(method string, uri string, headers http.Header, cookies []*http.Cookie, payload []byte) error {
	task := task{
		Method:         method,
		URL:            uri,
		Extra:          httpExtraFromHeadersAndCookies(headers, cookies),
		StreamResponse: false,
	}

	conn, err := dialTask(task)
	if err != nil {
		return err
	}

	if _, err = conn.Write(payload); err != nil {
		return err
	}

	err = CheckOK(conn)
	if err != nil {
		return err
	}

	conn.Close()
	return nil
}

func dialTask(task task) (*websocket.Conn, error) {
	data, err := json.Marshal(task)
	if err != nil {
		return nil, err
	}

	mu.Lock()
	pending := conns
	mu.Unlock()
	if pending == nil {
		return nil, errors.New("browser dialer is not running")
	}
	var conn *websocket.Conn
	for {
		conn = <-pending
		if conn.WriteText(data) != nil {
			conn.Close()
		} else {
			break
		}
	}
	err = CheckOK(conn)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func CheckOK(conn *websocket.Conn) error {
	b := make([]byte, 1024)
	if n, err := conn.Read(b); err != nil {
		conn.Close()
		return err
	} else if s := string(b[:n]); s != "ok" {
		conn.Close()
		return errors.New(s)
	}

	return nil
}

func init() {
	// Reading the address must not start a server: the environment is
	// reloaded when an instance is created, also to check a config.
	platform.RegisterEnvReload(func() error {
		refreshAddress()
		return nil
	})
}
