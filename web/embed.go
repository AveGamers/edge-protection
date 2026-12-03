// Package web embeds the built single-page application into the edged binary.
//
// The dist/ directory is produced by `make web` (Vite build) and committed, so
// a plain `go build` yields a self-contained binary with the UI inside it —
// no separate web server, no files to deploy alongside. The same discipline as
// the BPF object: the artifact is built once, embedded, and shipped as one
// thing.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// Available reports whether a build is embedded. False when dist/ holds only
// the placeholder, so edged can serve the API alone during development without
// a built UI.
func Available() bool {
	entries, err := dist.ReadDir("dist")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Name() == "index.html" {
			return true
		}
	}
	return false
}

// Handler serves the SPA. Real files (JS, CSS, assets) are served directly;
// everything else falls back to index.html so client-side routes like
// /filter or /audit resolve on a full page load or refresh.
//
// API paths are never handled here — the caller mounts this only for non-/api
// routes — so a missing API endpoint returns a real 404 rather than the SPA
// shell, which would be a confusing thing to debug.
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic("web: embedded dist is malformed: " + err.Error())
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Serve a real file if it exists; otherwise the SPA shell.
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			clean = "index.html"
		}
		if _, err := fs.Stat(sub, clean); err != nil {
			// Not a real file — hand the SPA its entrypoint and let the router
			// take over.
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		// Hashed assets are immutable; let the browser cache them hard. The
		// HTML itself must not be cached, or a deploy would not take effect.
		if strings.HasPrefix(clean, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	})
}
