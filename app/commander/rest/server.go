// Package rest is the HTTP + JSON control API of a running instance. It shares
// the port of the "api" block with the gRPC services and the /debug endpoints,
// and it speaks the configuration's own language: an outbound, an inbound, a
// rule or a user is posted as the JSON it is written as in config.json.
//
// Every resource is a plain GET that returns JSON. The live ones (/traffic,
// /memory, /connections, /logs) also stream: add ?watch to receive one JSON
// document per line, or open them as a WebSocket to receive one per message.
package rest

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
)

// ConfigReader reads the parts of a configuration the API accepts, in the JSON
// they are written as in a configuration file. The configuration loader provides
// it, so that this package does not depend on the loader.
type ConfigReader interface {
	// Inbounds reads one inbound, a list of them, or {"inbounds": [...]}.
	Inbounds(data []byte) ([]*core.InboundHandlerConfig, error)
	// Outbounds reads one outbound, a list of them, or {"outbounds": [...]}.
	Outbounds(data []byte) ([]*core.OutboundHandlerConfig, error)
	// Routing reads a "routing" block, a list of rules, or a single rule.
	Routing(data []byte) (*router.Config, error)
	// Users reads one client or a list of them, as they are written in the
	// "clients" of an inbound whose built settings are inboundSettings.
	Users(inboundSettings any, data []byte) ([]*protocol.User, error)
}

// Options configure the API.
type Options struct {
	// Secret, when set, is required of every request but the dashboard's.
	Secret string
	// AllowOrigins are the browser origins allowed to call the API; "*" allows
	// any. Empty means any when Secret is set and none otherwise, so that a web
	// page cannot drive an API that has no secret.
	AllowOrigins []string
	// UI is a directory of a web dashboard to serve at /ui/ instead of the
	// built-in one, or "off" for none.
	UI string
	// Reader reads posted configuration. Without one, the endpoints that take a
	// configuration answer 501.
	Reader ConfigReader
	// Extra serves what this API does not, e.g. /debug; it sits behind the same
	// authentication.
	Extra http.Handler
}

// API is the HTTP handler of the control API. Close it to end its streams and
// background sampling.
type API struct {
	ctx      context.Context
	cancel   context.CancelFunc
	instance *core.Instance
	opts     Options
	mux      *http.ServeMux
	started  time.Time
	routes   []string

	ihm        inbound.Manager
	ohm        outbound.Manager
	router     routing.Router
	dispatcher routing.Dispatcher
	stats      stats.Manager
	dns        dns.Client

	traffic *trafficSampler
	logs    *logBuffer
}

// New builds the API of the instance in ctx. It must be called once the
// instance's features exist, i.e. when the API starts.
func New(ctx context.Context, opts Options) (*API, error) {
	a := &API{
		instance: core.MustFromContext(ctx),
		opts:     opts,
		mux:      http.NewServeMux(),
		started:  time.Now(),
	}
	a.ctx, a.cancel = context.WithCancel(ctx)

	v := a.instance
	a.ihm, _ = v.GetFeature(inbound.ManagerType()).(inbound.Manager)
	a.ohm, _ = v.GetFeature(outbound.ManagerType()).(outbound.Manager)
	a.router, _ = v.GetFeature(routing.RouterType()).(routing.Router)
	a.dispatcher, _ = v.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	a.stats, _ = v.GetFeature(stats.ManagerType()).(stats.Manager)
	a.dns, _ = v.GetFeature(dns.ClientType()).(dns.Client)
	if a.ihm == nil || a.ohm == nil || a.dispatcher == nil {
		return nil, errors.New("the HTTP API needs the inbound and outbound managers and a dispatcher")
	}
	if ft, ok := a.dispatcher.(routing.FlowTracker); ok {
		ft.TrackFlows()
	}

	a.traffic = newTrafficSampler(a.ctx, a.flowTracker())
	a.logs = newLogBuffer(a.ctx, 500)
	a.registerRoutes()
	return a, nil
}

// Close ends the streams being served and the background sampling.
func (a *API) Close() error {
	a.cancel()
	return nil
}

func (a *API) observatory() extension.Observatory {
	o, _ := a.instance.GetFeature(extension.ObservatoryType()).(extension.Observatory)
	return o
}

func (a *API) flowTracker() routing.FlowTracker {
	ft, _ := a.dispatcher.(routing.FlowTracker)
	return ft
}

// handle registers a route and remembers it for the index.
func (a *API) handle(pattern string, h func(http.ResponseWriter, *http.Request)) {
	a.mux.HandleFunc(pattern, h)
	a.routes = append(a.routes, pattern)
}

func (a *API) registerRoutes() {
	a.handle("GET /{$}", a.getIndex)
	a.handle("GET /version", a.getVersion)
	a.handle("GET /memory", a.getMemory)
	a.handle("GET /traffic", a.getTraffic)

	a.handle("GET /connections", a.getConnections)
	a.handle("DELETE /connections", a.deleteConnections)
	a.handle("DELETE /connections/{id}", a.deleteConnection)

	a.handle("GET /logs", a.getLogs)

	a.handle("GET /inbounds", a.getInbounds)
	a.handle("POST /inbounds", a.postInbounds)
	a.handle("GET /inbounds/{tag}", a.getInbound)
	a.handle("PUT /inbounds/{tag}", a.putInbound)
	a.handle("DELETE /inbounds/{tag}", a.deleteInbound)
	a.handle("GET /inbounds/{tag}/users", a.getUsers)
	a.handle("POST /inbounds/{tag}/users", a.postUsers)
	a.handle("GET /inbounds/{tag}/users/{email}", a.getUser)
	a.handle("DELETE /inbounds/{tag}/users/{email}", a.deleteUser)

	a.handle("GET /outbounds", a.getOutbounds)
	a.handle("POST /outbounds", a.postOutbounds)
	a.handle("GET /outbounds/{tag}", a.getOutbound)
	a.handle("PUT /outbounds/{tag}", a.putOutbound)
	a.handle("DELETE /outbounds/{tag}", a.deleteOutbound)
	a.handle("GET /outbounds/{tag}/delay", a.getOutboundDelay)

	a.handle("GET /balancers", a.getBalancers)
	a.handle("GET /balancers/{tag}", a.getBalancer)
	a.handle("PUT /balancers/{tag}/override", a.putBalancerOverride)
	a.handle("DELETE /balancers/{tag}/override", a.deleteBalancerOverride)
	a.handle("GET /balancers/{tag}/delay", a.getBalancerDelay)

	a.handle("GET /rules", a.getRules)
	a.handle("POST /rules", a.postRules)
	a.handle("PUT /rules", a.putRules)
	a.handle("DELETE /rules/{ruleTag}", a.deleteRule)
	a.handle("GET /route", a.getRoute)

	a.handle("GET /dns", a.getDNS)

	a.handle("GET /stats", a.getStats)
	a.handle("POST /stats/reset", a.resetStats)
	a.handle("GET /stats/online", a.getOnline)

	a.registerUI()
	if a.opts.Extra != nil {
		a.mux.Handle("/debug/", a.opts.Extra)
	}
}

// ServeHTTP implements http.Handler: CORS, then authentication, then the route.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && a.originAllowed(origin) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Max-Age", "600")
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				h.Set("Access-Control-Allow-Private-Network", "true")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	// A page of another origin can send a POST that needs no preflight (a
	// text/plain body), so CORS alone does not stop it from changing anything:
	// refuse the changes it was not allowed to make.
	if origin := r.Header.Get("Origin"); origin != "" && !safeMethod(r.Method) && !a.originAllowed(origin) && !sameOrigin(r, origin) {
		writeError(w, http.StatusForbidden, "cross_origin", "origin "+origin+" is not allowed to change this instance; see api.allowOrigins")
		return
	}
	if !a.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="xray"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid secret is required: send it as \"Authorization: Bearer <secret>\" or ?token=<secret>")
		return
	}
	a.mux.ServeHTTP(w, r)
}

// redirectRelative redirects to a path relative to the request, which
// http.Redirect would make absolute: behind a reverse proxy that mounts the API
// under a prefix, only a relative one stays under it.
func redirectRelative(w http.ResponseWriter, to string, code int) {
	w.Header().Set("Location", to)
	w.WriteHeader(code)
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func (a *API) uiEnabled() bool {
	return !strings.EqualFold(a.opts.UI, "off")
}

func (a *API) originAllowed(origin string) bool {
	if len(a.opts.AllowOrigins) == 0 {
		return a.opts.Secret != ""
	}
	return slices.ContainsFunc(a.opts.AllowOrigins, func(o string) bool {
		return o == "*" || strings.EqualFold(o, origin)
	})
}

func (a *API) authorized(r *http.Request) bool {
	if a.opts.Secret == "" {
		return true
	}
	if r.Method == http.MethodGet && a.uiEnabled() {
		if r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/") {
			return true // a dashboard is static files; it asks for the secret itself
		}
		if r.URL.Path == "/" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			return true // only redirected to the dashboard
		}
	}
	given := r.URL.Query().Get("token")
	if auth := r.Header.Get("Authorization"); auth != "" {
		if v, ok := strings.CutPrefix(auth, "Bearer "); ok {
			given = v
		}
	}
	return subtle.ConstantTimeCompare([]byte(given), []byte(a.opts.Secret)) == 1
}

// getIndex lists the routes, so that the API can be explored with curl alone.
// A browser that opens the bare address is sent to the dashboard.
func (a *API) getIndex(w http.ResponseWriter, r *http.Request) {
	if a.uiEnabled() && strings.Contains(r.Header.Get("Accept"), "text/html") {
		redirectRelative(w, "ui/", http.StatusFound)
		return
	}
	routes := slices.Clone(a.routes)
	routes = slices.DeleteFunc(routes, func(s string) bool { return s == "GET /{$}" })
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    "Xray",
		"version": core.Version(),
		"routes":  routes,
		"streams": "GET /traffic, /memory, /connections and /logs accept ?watch (NDJSON) or a WebSocket upgrade; ?interval=<ms> sets the pace",
	})
}

// decodeBody reads a JSON body of at most 8 MiB.
func decodeBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body := http.MaxBytesReader(w, r.Body, 8<<20)
	var raw json.RawMessage
	if err := json.NewDecoder(body).Decode(&raw); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "the body is not JSON: "+err.Error())
		return nil, false
	}
	return raw, true
}

func (a *API) reader(w http.ResponseWriter) (ConfigReader, bool) {
	if a.opts.Reader == nil {
		writeError(w, http.StatusNotImplemented, "no_reader", "this build cannot read configuration over the API")
		return nil, false
	}
	return a.opts.Reader, true
}
