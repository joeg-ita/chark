// Package web is the interface for the browser: static files that call the API of the same
// server. They need nothing from other sites.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

// Path is where the pages are.
const Path = "/ui/"

//go:embed static
var files embed.FS

// policy allows only the files of this server. Scripts and styles in the page do not run, so
// a name that contains HTML cannot do anything even if a page wrote it by mistake.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

// Handler serves the pages under Path.
func Handler() http.Handler {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	server := http.StripPrefix(strings.TrimSuffix(Path, "/"), http.FileServerFS(static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		if r.URL.Path == Path+"oidc" { // where the identity provider sends the browser back
			http.ServeFileFS(w, r, static, "index.html")
			return
		}
		server.ServeHTTP(w, r)
	})
}
