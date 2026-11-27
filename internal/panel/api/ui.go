package api

import (
	"bytes"
	"html"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/behzadtaghdisi/asanspart/web"
)

// uiCSP keeps the interface to its own files. Styles may be inline because
// the component library sets them at run time.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
	"font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

// ui serves the web interface: files under assets/ as they are, and
// index.html for every other path, so the interface's own routes work on
// reload. index.html learns the secret base path from a meta tag.
func (s *Server) ui() http.HandlerFunc {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		panic(err)
	}
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "the web interface is not built; run: make web", http.StatusNotFound)
		}
	}
	base := s.base + "/"
	page := bytes.Replace(index, []byte("<head>"), []byte(`<head><base href="`+html.EscapeString(base)+
		`"><meta name="asp-base" content="`+html.EscapeString(s.base)+`">`), 1)
	files := http.FileServerFS(dist)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p != "" && p != "index.html" {
			if st, err := fs.Stat(dist, p); err == nil && !st.IsDir() {
				if strings.HasPrefix(p, "assets/") {
					h.Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(p, "assets/") || path.Ext(p) != "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		w.Write(page) //nolint:errcheck
	}
}
