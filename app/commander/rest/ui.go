package rest

import (
	"net/http"
	"strings"

	"github.com/xtls/xray-core/app/commander/rest/dashboard"
)

// registerUI serves a dashboard at /ui/: the built-in one, or the files of the
// directory the configuration names.
func (a *API) registerUI() {
	if !a.uiEnabled() {
		return
	}
	if a.builtInUI() {
		// The built-in dashboard is one more client of this API, called
		// in-process; it signs its users in itself.
		d := dashboard.New(dashboard.Options{API: a, Secret: a.opts.Secret, Context: a.ctx})
		a.mux.Handle("/ui/", http.StripPrefix("/ui", d))
	} else {
		a.mux.Handle("GET /ui/", staticUI(a.opts.UI))
	}
	a.mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		redirectRelative(w, "ui/", http.StatusMovedPermanently)
	})
}

func (a *API) builtInUI() bool { return a.opts.UI == "" }

// uiPath says whether a request is for the dashboard, which needs no secret:
// the built-in one asks for it itself, and a directory is static files that
// call the API with the secret their user gives.
func (a *API) uiPath(r *http.Request) bool {
	if !a.uiEnabled() || r.URL.Path != "/ui" && !strings.HasPrefix(r.URL.Path, "/ui/") {
		return false
	}
	return r.Method == http.MethodGet || a.builtInUI()
}

// staticUI serves the files of dir.
func staticUI(dir string) http.Handler {
	server := http.StripPrefix("/ui/", http.FileServer(http.Dir(dir)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Revalidate, so that an updated dashboard is not hidden by a cache.
		w.Header().Set("Cache-Control", "no-cache")
		server.ServeHTTP(w, r)
	})
}
