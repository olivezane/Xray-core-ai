package rest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFrontAPI builds an API with only what sits in front of the routes:
// authentication, the origin check, the index and the dashboard.
func newFrontAPI(opts Options) *API {
	a := &API{opts: opts, mux: http.NewServeMux()}
	a.handle("GET /{$}", a.getIndex)
	a.handle("POST /outbounds", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
	a.registerUI()
	return a
}

func serve(a *API, method, target string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader("{}"))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestBuiltInDashboard(t *testing.T) {
	a := newFrontAPI(Options{Secret: "s3cret"})

	w := serve(a, http.MethodGet, "/ui/", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /ui/ without the secret: %d", w.Code)
	}
	page := w.Body.String()
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "require-trusted-types-for 'script'") {
		t.Errorf("CSP of the dashboard: %q", csp)
	}
	// Everything the page loads is embedded and served.
	for _, file := range []string{"app.js", "app.css", "theme.js"} {
		if !strings.Contains(page, `"`+file+`"`) {
			t.Errorf("index.html does not load %s", file)
		}
		w := serve(a, http.MethodGet, "/ui/"+file, nil)
		body, _ := io.ReadAll(w.Body)
		if w.Code != http.StatusOK || len(body) == 0 {
			t.Errorf("GET /ui/%s: %d, %d bytes", file, w.Code, len(body))
		}
	}
	if ct := serve(a, http.MethodGet, "/ui/app.js", nil).Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("app.js is served as %q", ct)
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

func TestDashboardOff(t *testing.T) {
	a := newFrontAPI(Options{UI: "off"})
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
	a := newFrontAPI(Options{})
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
	a = newFrontAPI(Options{AllowOrigins: []string{"http://evil.example"}})
	if w := serve(a, http.MethodPost, "/outbounds", evil); w.Code != http.StatusCreated {
		t.Errorf("POST from an allowed origin: %d", w.Code)
	}
}
