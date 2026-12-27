package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/api"
)

var ctx = context.Background()

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c, err := New(s.URL+"/", "secret")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestServer(t *testing.T) {
	for in, want := range map[string]string{"https://Chark.example.com/": "https://chark.example.com", "https://h:8443/base/": "https://h:8443/base",
		"http://127.0.0.1:8080": "http://127.0.0.1:8080", "http://localhost": "http://localhost", "http://[::1]:1": "http://[::1]:1"} {
		if got, err := Server(in); got != want || err != nil {
			t.Errorf("%s: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "chark.example.com", "http://chark.example.com", "http://192.168.1.1", "ftp://h", "https://", "https://u:hunter2@h", "https://h?x", "https://h#x", "%"} {
		if _, err := New(in, "x"); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestErrors(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/problem":
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"title":"Not Found","status":404,"code":"not_found","detail":"no such project"}`)
		case "/api/v1/broken":
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"title":"Internal Server Error","status":500,"code":"internal","requestId":"R1"}`)
		case "/api/v1/html":
			w.WriteHeader(502)
			_, _ = io.WriteString(w, "<html>")
		case "/api/v1/garbage":
			_, _ = io.WriteString(w, "not json")
		}
	})
	for path, msg := range map[string]string{"problem": "no such project", "broken": "internal server error (request R1)", "html": "is it a chark server", "garbage": "reading the answer"} {
		if err := c.Do(ctx, "GET", Path(path), nil, &struct{}{}); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v", path, err)
		}
	}
	err := c.Download(ctx, Path("problem"), io.Discard)
	if !HasCode(err, api.CodeNotFound) || HasCode(err, "other") || HasCode(errors.New("x"), api.CodeNotFound) {
		t.Errorf("code: %v", err)
	}
	if err := c.Do(ctx, "POST", Path("x"), func() {}, nil); err == nil {
		t.Error("a value that is not JSON was sent")
	}
	if Path("a/b", "c d", "..") != "/api/v1/a%2Fb/c%20d/.." {
		t.Errorf("path = %s", Path("a/b", "c d", ".."))
	}
}

// A redirect could send the token elsewhere.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = append(got, r.Header.Get("Authorization")) }))
	defer other.Close()
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Error("no token")
		}
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if err := c.Do(ctx, "GET", Path("me"), nil, nil); err == nil || len(got) != 0 {
		t.Errorf("redirect: %v, %v", err, got)
	}
}

func TestUpload(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "refused") {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"title":"Forbidden","status":403,"code":"forbidden"}`)
			return
		}
		mr, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			return
		}
		var parts []string
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			parts = append(parts, p.FormName()+"="+strings.TrimSpace(string(b)))
		}
		if len(parts) == 2 && parts[0] == `request={"target":"a","kind":"file"}` && parts[1] == "artifact=hello" {
			_, _ = io.WriteString(w, `{"id":"S1"}`)
			return
		}
		w.WriteHeader(400)
	})
	in := api.UploadScanRequest{Target: "a", Kind: "file"}
	hello := func(w io.Writer) error { _, err := io.WriteString(w, "hello"); return err }
	if sc, err := c.Upload(ctx, "web", in, hello); err != nil || sc.ID != "S1" {
		t.Errorf("upload: %+v, %v", sc, err)
	}
	// A refusal arrives while there is still a lot to send.
	big := func(w io.Writer) error {
		for range 1000 {
			if _, err := w.Write(make([]byte, 1<<16)); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := c.Upload(ctx, "refused", in, big); !HasCode(err, api.CodeForbidden) {
		t.Errorf("refused: %v", err)
	}
	boom := errors.New("cannot read the file")
	if _, err := c.Upload(ctx, "web", in, func(io.Writer) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("local error: %v", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Upload(stopped, "web", in, big); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}
