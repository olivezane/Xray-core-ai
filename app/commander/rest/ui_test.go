package rest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newFrontAPI builds an API with only what sits in front of the routes:
// authentication, the origin check, the index and the dashboard.
func newFrontAPI(t *testing.T, opts Options) *API {
	a := &API{ctx: t.Context(), opts: opts, mux: http.NewServeMux()}
	a.handle("GET /{$}", a.getIndex)
	a.handle("POST /outbounds", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
	a.registerUI()
	return a
}

func serve(a *API, method, target string, header map[string]string) *httptest.ResponseRecorder {
	return serveBody(a, method, target, "{}", header)
}

func serveBody(a *API, method, target, body string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestBuiltInDashboard(t *testing.T) {
	a := newFrontAPI(t, Options{Secret: "s3cret"})

	// Without a session the dashboard asks for the secret, staying relative
	// so that a reverse proxy's prefix is kept.
	w := serve(a, http.MethodGet, "/ui/", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "login" {
		t.Fatalf("GET /ui/ without a session: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if w := serve(a, http.MethodGet, "/ui/part/overview", map[string]string{"HX-Request": "true"}); w.Code != http.StatusUnauthorized || w.Header().Get("HX-Redirect") != "login" {
		t.Errorf("htmx request without a session: %d, HX-Redirect %q", w.Code, w.Header().Get("HX-Redirect"))
	}

	w = serve(a, http.MethodGet, "/ui/login", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /ui/login: %d", w.Code)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP of the dashboard: %q", csp)
	}
	if !strings.Contains(w.Body.String(), `href="assets/app.css"`) {
		t.Error("the login page does not load the stylesheet")
	}

	// Everything a page loads is embedded and served to anyone.
	for file, kind := range map[string]string{"app.js": "javascript", "htmx.min.js": "javascript", "app.css": "text/css", "icon.svg": "image/svg+xml"} {
		w := serve(a, http.MethodGet, "/ui/assets/"+file, nil)
		body, _ := io.ReadAll(w.Body)
		if w.Code != http.StatusOK || len(body) == 0 || !strings.Contains(w.Header().Get("Content-Type"), kind) {
			t.Errorf("GET /ui/assets/%s: %d, %d bytes, %q", file, w.Code, len(body), w.Header().Get("Content-Type"))
		}
	}

	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://example.com"}
	if w := serveBody(a, http.MethodPost, "/ui/login", url.Values{"secret": {"wrong"}}.Encode(), form); w.Code != http.StatusUnauthorized {
		t.Errorf("sign in with a wrong secret: %d", w.Code)
	}
	w = serveBody(a, http.MethodPost, "/ui/login", url.Values{"secret": {"s3cret"}}.Encode(), form)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("sign in: %d, cookies %v", w.Code, cookies)
	}
	if strings.Contains(cookies[0].Value, "s3cret") {
		t.Error("the session cookie holds the secret")
	}
	session := map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}
	if w := serve(a, http.MethodGet, "/ui/", session); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `hx-get="part/overview"`) {
		t.Errorf("GET /ui/ signed in: %d", w.Code)
	}
	// The session opens the dashboard, not the API.
	if w := serve(a, http.MethodGet, "/", session); w.Code != http.StatusUnauthorized {
		t.Errorf("GET / with only a session: %d", w.Code)
	}

	// A page of another local service shares the site, so the browser sends
	// the session along; the dashboard still refuses it.
	sameSite := map[string]string{"Cookie": session["Cookie"], "Sec-Fetch-Site": "same-site", "Origin": "http://example.com:8080"}
	if w := serve(a, http.MethodPost, "/ui/settings", sameSite); w.Code != http.StatusForbidden {
		t.Errorf("POST /ui/settings from another port: %d", w.Code)
	}
	ownPage := map[string]string{"Cookie": session["Cookie"], "Sec-Fetch-Site": "same-origin", "Origin": "http://example.com"}
	if w := serve(a, http.MethodPost, "/ui/settings", ownPage); w.Code != http.StatusNoContent {
		t.Errorf("POST /ui/settings from the dashboard: %d", w.Code)
	}

	// Another origin cannot sign in or act through the dashboard.
	evil := map[string]string{"Origin": "http://evil.example", "Content-Type": "application/x-www-form-urlencoded"}
	a = newFrontAPI(t, Options{Secret: "s3cret", AllowOrigins: []string{"http://other.example"}})
	if w := serveBody(a, http.MethodPost, "/ui/login", "secret=s3cret", evil); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin sign in: %d", w.Code)
	}

	// A browser opening the bare address lands on the dashboard; an API client
	// still needs the secret.
	w = serve(a, http.MethodGet, "/", map[string]string{"Accept": "text/html,application/xhtml+xml"})
	if w.Code != http.StatusFound || w.Header().Get("Location") != "ui/" {
		t.Errorf("GET / from a browser: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if w := serve(a, http.MethodGet, "/", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("GET / without the secret: %d", w.Code)
	}
	if w := serve(a, http.MethodGet, "/", map[string]string{"Authorization": "Bearer s3cret"}); w.Code != http.StatusOK {
		t.Errorf("GET / with the secret: %d", w.Code)
	}
}

func TestDashboardWithoutSecret(t *testing.T) {
	a := newFrontAPI(t, Options{})
	if w := serve(a, http.MethodGet, "/ui/", nil); w.Code != http.StatusOK {
		t.Errorf("GET /ui/ without a secret set: %d", w.Code)
	}
	if w := serve(a, http.MethodGet, "/ui/login", nil); w.Code != http.StatusSeeOther {
		t.Errorf("GET /ui/login without a secret set: %d", w.Code)
	}
}

func TestDashboardDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>mine</title>"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newFrontAPI(t, Options{Secret: "s3cret", UI: dir})
	w := serve(a, http.MethodGet, "/ui/", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "mine") {
		t.Errorf("GET /ui/ of a directory: %d", w.Code)
	}
	// Static files are read freely; nothing else under /ui/ passes without
	// the secret.
	if w := serve(a, http.MethodPost, "/ui/login", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("POST /ui/login with a directory: %d", w.Code)
	}
}

func TestDashboardOff(t *testing.T) {
	a := newFrontAPI(t, Options{UI: "off"})
	if w := serve(a, http.MethodGet, "/ui/", nil); w.Code != http.StatusNotFound {
		t.Errorf("GET /ui/ with ui off: %d", w.Code)
	}
	if w := serve(a, http.MethodGet, "/", map[string]string{"Accept": "text/html"}); w.Code != http.StatusOK {
		t.Errorf("GET / with ui off: %d", w.Code)
	}
}

func TestCrossOriginChanges(t *testing.T) {
	evil := map[string]string{"Origin": "http://evil.example", "Content-Type": "text/plain"}

	// No secret: a page of another origin must not change anything, even with
	// a request that needs no preflight.
	a := newFrontAPI(t, Options{})
	if w := serve(a, http.MethodPost, "/outbounds", evil); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST without a secret: %d", w.Code)
	}
	if w := serve(a, http.MethodPost, "/outbounds", map[string]string{"Origin": "http://example.com"}); w.Code != http.StatusCreated {
		t.Errorf("same-origin POST: %d", w.Code) // httptest's Host is example.com
	}
	if w := serve(a, http.MethodPost, "/outbounds", nil); w.Code != http.StatusCreated {
		t.Errorf("POST without an Origin (curl): %d", w.Code)
	}

	// Allowed origins may.
	a = newFrontAPI(t, Options{AllowOrigins: []string{"http://evil.example"}})
	if w := serve(a, http.MethodPost, "/outbounds", evil); w.Code != http.StatusCreated {
		t.Errorf("POST from an allowed origin: %d", w.Code)
	}
}
