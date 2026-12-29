package servercli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/pkg/api"
)

// buffer can be read while the server writes the log.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb buffer
	code := (&CLI{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb}).Run(context.Background(), args)
	return code, out.String(), errb.String()
}

func database(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("CHARK_SERVER_CONFIG", "")
	url := pgtest.URL(t)
	t.Setenv(config.DatabaseURLEnv, url)
	return url
}

// From an empty database to an authenticated request.
func TestServe(t *testing.T) {
	database(t)
	const password = "correct horse battery"
	if code, _, errs := run(t, password+"\n", "admin", "create", "Root"); code != 0 || strings.Contains(errs, password) {
		t.Fatalf("admin create: %d %s", code, errs)
	}
	if err := os.WriteFile("chark-server.yml", []byte("listen: 127.0.0.1:0\nmetrics_listen: 127.0.0.1:0\ndata_dir: data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var log buffer
	done := make(chan int, 1)
	go func() {
		done <- (&CLI{Stdin: strings.NewReader(""), Stdout: &log, Stderr: &log}).Run(ctx, []string{"serve"})
	}()
	var addr string
	for deadline := time.Now().Add(15 * time.Second); addr == ""; time.Sleep(10 * time.Millisecond) {
		if m := regexp.MustCompile(`msg=listening address=(\S+)`).FindStringSubmatch(log.String()); m != nil {
			addr = m[1]
		} else if time.Now().After(deadline) {
			t.Fatalf("the server did not start:\n%s", log.String())
		}
	}
	login := func(pw string) (int, string) {
		resp, err := http.Post("http://"+addr+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"root","password":"`+pw+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct{ Token string }
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body.Token
	}
	status, token := login(password)
	if status != 200 {
		t.Fatalf("login: %d\n%s", status, log.String())
	}
	req, _ := http.NewRequest("GET", "http://"+addr+"/api/v1/plugins", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(body.String(), `"cyclonedx-json"`) {
		t.Errorf("plugins: %d %s", resp.StatusCode, body.String())
	}

	scanWithKey(t, "http://"+addr, token)

	// The metrics are only on their own address.
	resp, err = http.Get("http://" + regexp.MustCompile(`msg=metrics address=(\S+)`).FindStringSubmatch(log.String())[1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body.Reset()
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	for _, l := range []string{`chark_http_requests_total{method="GET",route="/api/v1/plugins",status="200"} 1`, "chark_scans_queued 0", "chark_scans_total{"} {
		if !strings.Contains(body.String(), l) {
			t.Errorf("no %q in the metrics:\n%s", l, body.String())
		}
	}
	if resp, err := http.Get("http://" + addr + "/metrics"); err != nil || resp.StatusCode != 404 {
		t.Errorf("metrics on the address of the API: %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}

	if code, _, errs := run(t, "another long password", "admin", "reset-password", "root"); code != 0 {
		t.Errorf("reset: %d %s", code, errs)
	}
	if status, _ := login(password); status != 401 {
		t.Errorf("old password: %d", status)
	}
	if status, _ := login("another long password"); status != 200 {
		t.Errorf("new password: %d", status)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d:\n%s", code, log.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
	if strings.Contains(log.String(), password) || strings.Contains(log.String(), token) {
		t.Errorf("secrets in the log:\n%s", log.String())
	}
}

// scanWithKey goes from a new project to the SBOM of an upload, using an API key.
func scanWithKey(t *testing.T, base, admin string) {
	t.Helper()
	do := func(token, method, path, contentType string, body io.Reader, out any) string {
		t.Helper()
		req, err := http.NewRequest(method, base+"/api/v1"+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s %v", method, path, resp.StatusCode, b, err)
		}
		if out != nil {
			if err := json.Unmarshal(b, out); err != nil {
				t.Fatal(err)
			}
		}
		return string(b)
	}
	do(admin, "POST", "/projects", "application/json", strings.NewReader(`{"slug":"web","name":"Web"}`), nil)
	var key api.NewAPIKey
	do(admin, "POST", "/projects/web/keys", "application/json", strings.NewReader(`{"name":"ci","role":"scanner"}`), &key)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := errors.Join(mw.WriteField("request", `{"name":"requirements.txt","kind":"file"}`),
		mw.WriteField("artifact", "flask==3.0.0\n"), mw.Close()); err != nil {
		t.Fatal(err)
	}
	var sc api.Scan
	do(key.Token, "POST", "/projects/web/scans", mw.FormDataContentType(), &buf, &sc)
	for deadline := time.Now().Add(15 * time.Second); sc.FinishedAt == nil; time.Sleep(20 * time.Millisecond) {
		do(key.Token, "GET", "/projects/web/scans/"+sc.ID, "", nil, &sc)
		if time.Now().After(deadline) {
			t.Fatalf("still %s", sc.Status)
		}
	}
	if sc.Status != "succeeded" {
		t.Fatalf("%+v", sc)
	}
	if sbom := do(key.Token, "GET", "/projects/web/scans/"+sc.ID+"/reports/cyclonedx-json", "", nil, nil); !strings.Contains(sbom, "pkg:pypi/flask@3.0.0") {
		t.Errorf("SBOM: %s", sbom)
	}
}

func TestAdminErrors(t *testing.T) {
	database(t)
	for _, c := range []struct {
		stdin string
		args  []string
		msg   string
	}{
		{"short\n", []string{"admin", "create", "root"}, "at least 12"},
		{"", []string{"admin", "create", "root"}, "at least 12"},
		{"correct horse battery", []string{"admin", "create", "not valid"}, "invalid value"},
		{"correct horse battery", []string{"admin", "reset-password", "nobody"}, "not found"},
		{"", []string{"admin", "create"}, "username"},
	} {
		if code, _, errs := run(t, c.stdin, c.args...); code != 2 || !strings.Contains(errs, c.msg) {
			t.Errorf("%v: %d %s, want %q", c.args, code, errs, c.msg)
		}
	}
	for i, want := range []int{0, 2} { // the second one already exists
		if code, _, errs := run(t, "correct horse battery\r\n", "admin", "create", "root"); code != want {
			t.Errorf("attempt %d: %d %s", i, code, errs)
		}
	}
}

func TestMigrateAndDatabaseErrors(t *testing.T) {
	database(t)
	for range 2 {
		if code, out, errs := run(t, "", "--log-format", "json", "migrate"); code != 0 || !strings.Contains(out, "up to date") {
			t.Errorf("migrate: %d %s %s", code, out, errs)
		}
	}
	t.Setenv(config.DatabaseURLEnv, "postgres://u:s3cret@127.0.0.1:1/x?connect_timeout=2")
	for _, args := range [][]string{{"migrate"}, {"serve"}, {"admin", "create", "x"}} {
		if code, _, errs := run(t, "", args...); code != 2 || strings.Contains(errs, "s3cret") {
			t.Errorf("%v without a database: %d %s", args, code, errs)
		}
	}
	t.Setenv(config.DatabaseURLEnv, "")
	if code, _, errs := run(t, "", "serve"); code != 2 || !strings.Contains(errs, config.DatabaseURLEnv) {
		t.Errorf("no URL: %d %s", code, errs)
	}
}

func TestServeErrors(t *testing.T) {
	database(t)
	for content, msg := range map[string]string{
		"data_dir: d\nlisten: 192.0.2.1:1\ninsecure_http: true": "listen",
		"plugins: {nope: {}}": "nope",
		"data_dir: d\nlisten: 127.0.0.1:0\ntls: {cert: no.pem, key: no.pem}": "no.pem",
		"secrets_key_file: no.key":                                      "no.key",
		"metrics_listen: nowhere":                                       "metrics_listen",
		"data_dir: d\nlisten: 127.0.0.1:0\nmetrics_listen: 192.0.2.1:1": "metrics_listen",
		"data_dir: /dev/null/x":                                         "data_dir",
	} {
		p := filepath.Join(t.TempDir(), "s.yml")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, errs := run(t, "", "-c", p, "serve"); code != 2 || !strings.Contains(errs, msg) {
			t.Errorf("%q: %d %s", content, code, errs)
		}
	}
}

func TestConfigVersionHelp(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CHARK_SERVER_CONFIG", "")
	if code, out, _ := run(t, "", "config", "validate"); code != 0 || !strings.Contains(out, "defaults") {
		t.Errorf("validate: %d %s", code, out)
	}
	for _, want := range []int{0, 2} { // it does not overwrite
		if code, _, errs := run(t, "", "config", "init"); code != want {
			t.Errorf("init: %d %s", code, errs)
		}
	}
	if code, out, errs := run(t, "", "config", "validate"); code != 0 || !strings.Contains(out, "chark-server.yml") {
		t.Errorf("validate: %d %s %s", code, out, errs)
	}
	for _, args := range [][]string{{"-c", "missing.yml", "config", "validate"}, {"nope"}} {
		if code, _, _ := run(t, "", args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
	for _, arg := range []string{"version", "--version"} {
		if code, out, _ := run(t, "", arg); code != 0 || !strings.HasPrefix(out, "chark-server ") {
			t.Errorf("%s: %d %s", arg, code, out)
		}
	}
	if code, out, _ := run(t, "", "--help"); code != 0 || !strings.Contains(out, "migrate") {
		t.Errorf("help: %d %s", code, out)
	}
}
