package rest

import (
	"embed"
	"io/fs"
	"net/http"
)

// dashboard is the built-in web dashboard, served at /ui/ unless the
// configuration names a directory of its own.
//
//go:embed ui
var dashboard embed.FS

func (a *API) registerUI() {
	if !a.uiEnabled() {
		return
	}
	a.mux.Handle("GET /ui/", uiHandler(a.opts.UI))
	a.mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		redirectRelative(w, "ui/", http.StatusMovedPermanently)
	})
}

// uiHandler serves the dashboard: the built-in one, or the files of dir.
func uiHandler(dir string) http.Handler {
	var files http.FileSystem
	if dir != "" {
		files = http.Dir(dir)
	} else {
		sub, err := fs.Sub(dashboard, "ui")
		if err != nil {
			panic(err) // the embedded tree is fixed at build time
		}
		files = http.FS(sub)
	}
	server := http.StripPrefix("/ui/", http.FileServer(files))
	builtIn := dir == ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// The built-in dashboard needs nothing but its own origin: no inline
		// script or style, no string-to-HTML sinks.
		if builtIn {
			h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"connect-src 'self' ws://"+r.Host+" wss://"+r.Host+"; object-src 'none'; base-uri 'none'; form-action 'none'; "+
				"frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
		}
		// Revalidate, so that an upgraded binary is not hidden by a cache.
		h.Set("Cache-Control", "no-cache")
		server.ServeHTTP(w, r)
	})
}
