package api

import (
	"bytes"
	"compress/gzip"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"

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
	packed := &gzipFiles{files: map[string][]byte{}}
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
				} else {
					h.Set("Cache-Control", "public, max-age=3600")
				}
				if z := packed.get(dist, p); z != nil {
					h.Set("Vary", "Accept-Encoding")
					if acceptsGzip(r) {
						h.Set("Content-Type", mime.TypeByExtension(path.Ext(p)))
						h.Set("Content-Encoding", "gzip")
						h.Set("Content-Length", strconv.Itoa(len(z)))
						w.Write(z) //nolint:errcheck
						return
					}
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

// gzipFiles keeps the interface's scripts and styles compressed. They are
// about 1 MB; sent as they are, the page stayed blank for long on a slow
// connection.
type gzipFiles struct {
	mu    sync.Mutex
	files map[string][]byte
}

// get returns a file compressed, or nil when that is no use for its type.
func (g *gzipFiles) get(dist fs.FS, name string) []byte {
	switch path.Ext(name) {
	case ".js", ".css", ".svg", ".json":
	default:
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if z, ok := g.files[name]; ok {
		return z
	}
	b, err := fs.ReadFile(dist, name)
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b) //nolint:errcheck // to memory
	zw.Close()  //nolint:errcheck
	z := buf.Bytes()
	if len(z) >= len(b) {
		z = nil
	}
	g.files[name] = z
	return z
}

func acceptsGzip(r *http.Request) bool {
	for _, v := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(v), ";")
		if strings.TrimSpace(name) == "gzip" {
			q = strings.ReplaceAll(q, " ", "")
			return q != "q=0" && !strings.HasPrefix(q, "q=0.0")
		}
	}
	return false
}
