package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/api"
)

// Ctrl-C when the server has created the scan and its answer is still on the way: the scan must
// not go on without anyone knowing its ID.
func TestInterruptWhileRequesting(t *testing.T) {
	server(t, "scan: {workers: 1}\ngit: {private_hosts: [127.0.0.1]}\n")
	u, err := url.Parse(os.Getenv("CHARK_SERVER"))
	if err != nil {
		t.Fatal(err)
	}
	interrupt := func() {}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.Request.Method == "POST" && strings.HasSuffix(r.Request.URL.Path, "/scans") {
			interrupt()
			time.Sleep(50 * time.Millisecond) // a client that stops at once does it here
		}
		return nil
	}
	front := httptest.NewServer(proxy)
	defer front.Close()
	t.Setenv("CHARK_SERVER", front.URL)
	ok(t, password, "login", "-u", "root")
	t.Setenv("CHARK_PROJECT", "web")
	ok(t, "", "project", "create", "web")
	repo, _ := silentServer(t)
	ok(t, "", "target", "create", "slow", "--repo", repo)
	write(t, "requirements.txt", "django==4.2.7\n")
	// The first one keeps the only worker busy, so the others cannot finish before they are canceled.
	busy := strings.TrimSpace(ok(t, "", "scan", "--no-wait", "--target", "slow"))
	for _, args := range [][]string{{"--target", "slow"}, {"--target", "slow", "--no-wait"}, {"requirements.txt"}, {"."}} {
		var ctx context.Context
		ctx, interrupt = context.WithCancel(context.Background())
		if code, _, errs := runWith(ctx, "", append([]string{"scan"}, args...)...); code != ExitError || !strings.Contains(errs, "was canceled") {
			t.Errorf("%v: %d %s", args, code, errs)
		}
		interrupt()
	}
	var scans []api.Scan
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "scans", "list")), &scans); err != nil || len(scans) != 5 {
		t.Fatalf("%v: %d scans", err, len(scans))
	}
	for _, sc := range scans {
		if sc.ID != busy && sc.Status != "canceled" {
			t.Errorf("scan %s of %s is %s", sc.ID, sc.Target, sc.Status)
		}
	}
	ok(t, "", "scans", "cancel", busy)
}

func TestLingering(t *testing.T) {
	parent, interrupt := context.WithCancel(context.Background())
	ctx, done := lingering(parent, 20*time.Millisecond)
	defer done()
	interrupt()
	if n, err := (untilDone{parent, io.Discard}).Write([]byte("x")); n != 0 || err != context.Canceled {
		t.Errorf("a file is still sent: %d %v", n, err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Error("a server that does not answer is waited for without end")
	}
	ctx, done = lingering(context.Background(), time.Hour)
	done()
	if ctx.Err() == nil {
		t.Error("done does not free the context")
	}
}
