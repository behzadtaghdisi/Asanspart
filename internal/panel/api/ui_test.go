package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/behzadtaghdisi/asanspart/web"
)

func TestInterfaceFilesAreCompressed(t *testing.T) {
	files, err := fs.Glob(web.Dist, "dist/assets/*.js")
	if err != nil || len(files) == 0 {
		t.Skip("the web interface is not built")
	}
	name := strings.TrimPrefix(files[0], "dist/")
	want, err := web.Dist.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	h := (&Server{base: "/secret"}).ui()
	get := func(path, encoding string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/"+path, nil)
		r.Header.Set("Accept-Encoding", encoding)
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}

	w := get(name, "br, gzip, deflate")
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(zr); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the compressed file is not the same: %v", err)
	}
	for _, enc := range []string{"", "br", "gzip;q=0"} {
		if w := get(name, enc); w.Header().Get("Content-Encoding") != "" || !bytes.Equal(w.Body.Bytes(), want) {
			t.Fatalf("Accept-Encoding %q: %v", enc, w.Header())
		}
	}
	if w := get("nodes", "gzip"); !strings.Contains(w.Body.String(), `content="/secret"`) {
		t.Fatal("the page does not know its base path")
	}
	if w := get("assets/old-chunk.js", "gzip"); w.Code != 404 {
		t.Fatalf("a script of an older version: %d", w.Code)
	}
}
