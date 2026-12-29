package web

import (
	"io/fs"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	h := Handler()
	for path, want := range map[string]struct {
		code int
		kind string
	}{"": {200, "text/html"}, "oidc": {200, "text/html"}, "app.js": {200, "text/javascript"}, "style.css": {200, "text/css"}, "logo.svg": {200, "image/svg+xml"},
		"nope": {404, "text/plain"}, "../web.go": {404, "text/plain"}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.Path = Path + path
		h.ServeHTTP(w, r)
		if w.Code != want.code || !strings.HasPrefix(w.Header().Get("Content-Type"), want.kind) {
			t.Errorf("%q: %d %v", path, w.Code, w.Header())
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%q: %v", path, w.Header())
		}
	}
}

// What the pages show comes from the artifacts: it must never become HTML or code. And they
// must work without the internet.
func TestPagesAreSafe(t *testing.T) {
	unsafe := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|localStorage|srcdoc|(src|href|url)\s*[=(:]\s*["'(]?https?:`)
	err := fs.WalkDir(files, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(p)
		if m := unsafe.Find(b); m != nil {
			t.Errorf("%s has %s", p, m)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
