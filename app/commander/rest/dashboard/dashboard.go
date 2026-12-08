// Package dashboard is the built-in web dashboard of the HTTP API. Its pages
// are rendered on the server with gomponents, styled with daisyUI, and kept
// live with htmx; it reads and changes the instance only through the API.
//
// The stylesheet is generated: see style/input.css.
package dashboard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"

	g "maragu.dev/gomponents"
)

//go:embed assets
var assets embed.FS

// Options configure the dashboard.
type Options struct {
	// API is the HTTP API, called in-process.
	API http.Handler
	// Secret is the API's secret; when set, the dashboard asks for it once
	// and keeps a session cookie.
	Secret string
	// Context ends the dashboard's background work.
	Context context.Context
}

// Dashboard is an http.Handler serving the dashboard at the root it is mounted
// at: mount it with http.StripPrefix.
type Dashboard struct {
	api     *client
	ctx     context.Context
	session string // the session cookie's value; empty when there is no secret
	mux     *http.ServeMux
	once    sync.Once

	traffic trafficHistory
	conns   connSampler
	tests   probes // outbound tag → its last test
	members probes // "balancer\x00member" → its last test
	logs    logRing
}

const (
	sessionCookie = "xray_session"
	langCookie    = "xray_lang"
	themeCookie   = "xray_theme"
)

// themes are the daisyUI themes in the stylesheet; "" follows the system.
var themes = []string{"", "light", "dark", "corporate", "business", "nord", "dim"}

func New(o Options) *Dashboard {
	ctx := o.Context
	if ctx == nil {
		ctx = context.Background()
	}
	d := &Dashboard{api: &client{api: o.API, secret: o.Secret}, ctx: ctx, mux: http.NewServeMux()}
	if o.Secret != "" {
		mac := hmac.New(sha256.New, []byte(o.Secret))
		mac.Write([]byte("xray dashboard session"))
		d.session = hex.EncodeToString(mac.Sum(nil))
	}
	d.routes()
	return d
}

func (d *Dashboard) routes() {
	files, _ := fs.Sub(assets, "assets")
	d.mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(files)))
	d.mux.HandleFunc("GET /login", d.loginPage)
	d.mux.HandleFunc("POST /login", d.login)
	d.mux.HandleFunc("POST /logout", d.logout)
	d.mux.HandleFunc("POST /settings", d.settings)

	d.mux.HandleFunc("GET /{$}", d.overviewPage)
	d.mux.HandleFunc("GET /part/header", d.headerPart)
	d.mux.HandleFunc("GET /part/overview", d.overviewPart)

	d.mux.HandleFunc("GET /connections", d.connectionsPage)
	d.mux.HandleFunc("GET /part/connections", d.connectionsPart)
	d.mux.HandleFunc("DELETE /connections", d.closeConnections)
	d.mux.HandleFunc("DELETE /connections/{id}", d.closeConnection)

	d.mux.HandleFunc("GET /outbounds", d.outboundsPage)
	d.mux.HandleFunc("GET /part/outbounds", d.outboundsPart)
	d.mux.HandleFunc("POST /outbounds", d.addOutbounds)
	d.mux.HandleFunc("POST /outbounds/test-all", d.testAllOutbounds)
	d.mux.HandleFunc("GET /outbounds/{tag}", d.outboundDetails)
	d.mux.HandleFunc("DELETE /outbounds/{tag}", d.deleteOutbound)
	d.mux.HandleFunc("POST /outbounds/{tag}/test", d.testOutbound)

	d.mux.HandleFunc("GET /routing", d.routingPage)
	d.mux.HandleFunc("GET /part/route", d.routePart)
	d.mux.HandleFunc("GET /part/dns", d.dnsPart)
	d.mux.HandleFunc("GET /part/balancers", d.balancersPart)
	d.mux.HandleFunc("GET /part/rules", d.rulesPart)
	d.mux.HandleFunc("PUT /balancers/{tag}/pin", d.pinBalancer)
	d.mux.HandleFunc("DELETE /balancers/{tag}/pin", d.unpinBalancer)
	d.mux.HandleFunc("POST /balancers/{tag}/test", d.testBalancer)
	d.mux.HandleFunc("POST /rules", d.addRules)
	d.mux.HandleFunc("DELETE /rules/{tag}", d.deleteRule)

	d.mux.HandleFunc("GET /inbounds", d.inboundsPage)
	d.mux.HandleFunc("GET /part/inbounds", d.inboundsPart)
	d.mux.HandleFunc("GET /part/users", d.usersPart)
	d.mux.HandleFunc("POST /inbounds", d.addInbounds)
	d.mux.HandleFunc("GET /inbounds/{tag}", d.inboundDetails)
	d.mux.HandleFunc("DELETE /inbounds/{tag}", d.deleteInbound)
	d.mux.HandleFunc("POST /inbounds/{tag}/users", d.addUsers)
	d.mux.HandleFunc("DELETE /inbounds/{tag}/users/{email}", d.removeUser)
	d.mux.HandleFunc("POST /inbounds/{tag}/users/{email}/disconnect", d.disconnectUser)

	d.mux.HandleFunc("GET /logs", d.logsPage)
	d.mux.HandleFunc("GET /part/logs", d.logsPart)
}

// csp allows nothing but the dashboard's own files: no inline script, no
// inline style, no other origin.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (d *Dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Content-Security-Policy", csp)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Cache-Control", "no-cache")

	if r.Method != http.MethodGet && r.Method != http.MethodHead && !fromItself(r) {
		http.Error(w, "only the dashboard's own pages can change anything", http.StatusForbidden)
		return
	}
	if p := r.URL.Path; !strings.HasPrefix(p, "/assets/") && p != "/login" && !d.signedIn(r) {
		// Relative, so that it stays under a reverse proxy's prefix.
		if r.Header.Get("HX-Request") != "" {
			hd.Set("HX-Redirect", "login")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hd.Set("Location", "login")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	d.once.Do(func() {
		go d.sampleTraffic(d.ctx)
		go d.followLogs(d.ctx)
	})
	d.mux.ServeHTTP(w, r)
}

// fromItself says whether a request comes from the dashboard's own pages. The
// session cookie is SameSite, but a site is a host on any port, so a page of
// another local service would still send it.
func fromItself(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return true
	case "":
		// An older browser: compare the origin, if any, with the host.
		origin := r.Header.Get("Origin")
		return origin == "" || origin == "http://"+r.Host || origin == "https://"+r.Host
	}
	return false
}

func (d *Dashboard) signedIn(r *http.Request) bool {
	if d.session == "" {
		return true
	}
	c, err := r.Cookie(sessionCookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(d.session)) == 1
}

func setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode,
	})
}

func (d *Dashboard) loginPage(w http.ResponseWriter, r *http.Request) {
	if d.session == "" || d.signedIn(r) {
		redirect(w, "./")
		return
	}
	render(w, loginView(langOf(r), themeOf(r), ""))
}

func (d *Dashboard) login(w http.ResponseWriter, r *http.Request) {
	given := r.PostFormValue("secret")
	if d.session != "" {
		mac := hmac.New(sha256.New, []byte(given))
		mac.Write([]byte("xray dashboard session"))
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(d.session)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			render(w, loginView(langOf(r), themeOf(r), langOf(r).T("The secret is wrong.")))
			return
		}
		setCookie(w, r, sessionCookie, d.session, 0)
	}
	redirect(w, "./")
}

func (d *Dashboard) logout(w http.ResponseWriter, r *http.Request) {
	setCookie(w, r, sessionCookie, "", -1)
	w.Header().Set("HX-Redirect", "login")
	redirect(w, "login")
}

// settings stores the theme or the language, then reloads the page.
func (d *Dashboard) settings(w http.ResponseWriter, r *http.Request) {
	const year = 365 * 24 * 3600
	_ = r.ParseForm()
	if v, ok := r.PostForm["theme"]; ok && len(v) == 1 && isTheme(v[0]) {
		if v[0] == "" {
			setCookie(w, r, themeCookie, "", -1) // follow the system again
		} else {
			setCookie(w, r, themeCookie, v[0], year)
		}
	}
	if v := r.PostFormValue("lang"); v == string(chinese) || v == string(english) {
		setCookie(w, r, langCookie, v, year)
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

func isTheme(v string) bool { return slices.Contains(themes, v) }

func themeOf(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && isTheme(c.Value) {
		return c.Value
	}
	return ""
}

// ---- answers

func render(w http.ResponseWriter, nodes ...g.Node) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	for _, n := range nodes {
		_ = n.Render(w)
	}
}

func redirect(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// eventHeader carries what an action has to say to app.js, which reads it once
// the request is over. Not HX-Trigger: that fires on the element that made the
// request, and the parts that refresh every second may have replaced it by
// then.
const eventHeader = "X-Xray-Event"

func event(w http.ResponseWriter, kind, msg string) {
	b, _ := json.Marshal(map[string]string{"kind": kind, "message": msg})
	// A header is read as Latin-1: escape everything else.
	var s strings.Builder
	for _, r := range string(b) {
		switch {
		case r < 0x80:
			s.WriteRune(r)
		case r > 0xFFFF:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&s, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(&s, `\u%04x`, r)
		}
	}
	w.Header().Set(eventHeader, s.String())
}

// done ends an action that changed something: the page closes the dialog it
// came from, says msg and refreshes what it shows.
func done(w http.ResponseWriter, msg string) {
	event(w, "done", msg)
	w.WriteHeader(http.StatusNoContent)
}

// fail reports an error of an action as a toast, leaving the page as it is.
func fail(w http.ResponseWriter, err error) {
	event(w, "error", err.Error())
	w.Header().Set("HX-Reswap", "none")
	w.WriteHeader(statusOf(err))
}

// formError shows an error in the form an action came from; the form names
// where with hx-target.
func formError(w http.ResponseWriter, err error) {
	w.WriteHeader(statusOf(err))
	render(w, errorText(err.Error()))
}

func statusOf(err error) int {
	var e *apiError
	if errors.As(err, &e) && e.Status >= 400 {
		return e.Status
	}
	return http.StatusUnprocessableEntity
}

// jsonBody reads the "json" field of a form: configuration as config.json
// has it.
func jsonBody(r *http.Request, l lang) ([]byte, error) {
	raw := strings.TrimSpace(r.PostFormValue("json"))
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil, errors.New(l.T("Not valid JSON: {0}", err.Error()))
	}
	return []byte(raw), nil
}
