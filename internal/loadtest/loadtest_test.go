package loadtest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// fake answers as a server that has room for one scan; the third one fails.
type fake struct {
	sync.Mutex
	projects map[string]bool
	scans    map[string]*api.Scan
	broken   bool
}

// setBroken takes the lock: a request that the client gave up can still be running.
func (f *fake) setBroken(b bool) {
	f.Lock()
	defer f.Unlock()
	f.broken = b
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	defer f.Unlock()
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := strings.TrimPrefix(r.URL.Path, api.Prefix)
	switch {
	case path == "/projects":
		var in api.CreateProjectRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.projects[in.Slug] {
			reply(409, api.Problem{Status: 409, Code: api.CodeConflict})
			return
		}
		f.projects[in.Slug] = true
		reply(201, api.Project{Slug: in.Slug})
	case f.broken:
		reply(500, api.Problem{Status: 500})
	case r.Method == "POST":
		_, _ = io.Copy(io.Discard, r.Body)
		for _, s := range f.scans {
			if s.FinishedAt == nil {
				reply(429, api.Problem{Status: 429, Code: api.CodeQueueFull})
				return
			}
		}
		id := string(rune('a' + len(f.scans)))
		f.scans[id] = &api.Scan{ID: id, Status: "queued", CreatedAt: time.Now()}
		reply(202, f.scans[id])
	default:
		s := f.scans[path[strings.LastIndex(path, "/")+1:]]
		start := s.CreatedAt.Add(time.Second)
		end := start.Add(2 * time.Second)
		s.StartedAt, s.FinishedAt, s.Status = &start, &end, "succeeded"
		if s.ID == "c" {
			s.Status, s.Error = "failed", "too hard"
		}
		reply(200, s)
	}
}

func start(t *testing.T) (*fake, *client.Client) {
	t.Helper()
	f := &fake{projects: map[string]bool{"load-0": true}, scans: map[string]*api.Scan{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	cl, err := client.New(srv.URL, "token")
	if err != nil {
		t.Fatal(err)
	}
	return f, cl
}

func options(t *testing.T) Options {
	t.Helper()
	o := Options{Prefix: "load", Projects: 2, Targets: 2, Scans: 6, Waiting: 3, Poll: time.Millisecond}
	for _, n := range []string{"b.jar", "a.jar"} {
		p := filepath.Join(t.TempDir(), n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.Files = append(o.Files, p)
	}
	return o
}

func TestRun(t *testing.T) {
	f, cl := start(t)
	r, err := Run(context.Background(), cl, options(t))
	if err != nil {
		t.Fatal(err)
	}
	f.Lock()
	defer f.Unlock()
	if len(r.Results) != 6 || len(f.scans) != 6 || !f.projects["load-1"] {
		t.Errorf("%d results, %d scans, projects %v", len(r.Results), len(f.scans), f.projects)
	}
	var out strings.Builder
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a.jar  3      2s        2s        1s        1s", "1 not succeeded: failed: too hard", "6 scans in"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is not in:\n%s", want, &out)
		}
	}
}

func TestErrors(t *testing.T) {
	f, cl := start(t)
	if _, err := Run(context.Background(), cl, Options{}); err == nil {
		t.Error("nothing to do accepted")
	}
	f.setBroken(true)
	if _, err := Run(context.Background(), cl, options(t)); err == nil {
		t.Error("the errors of the server were ignored")
	}
	f.setBroken(false)
	o := options(t)
	o.Files = []string{filepath.Join(t.TempDir(), "missing")}
	if _, err := Run(context.Background(), cl, o); err == nil {
		t.Error("a missing file was ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, cl, options(t)); err == nil {
		t.Error("canceled, but no error")
	}
}
