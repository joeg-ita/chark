package servercli

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
)

func TestVulnDB(t *testing.T) {
	database(t)
	srv := vulntest.New(t)
	conf := "listen: 127.0.0.1:0\ndata_dir: data\n" + srv.Config()
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile("chark-server.yml", []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(conf)
	if code, out, errs := run(t, "", "vulndb", "status"); code != 0 || !strings.Contains(out, "no vulnerability data") {
		t.Errorf("empty: %d %q %q", code, out, errs)
	}
	srv.Fail["/kev.json"] = 404
	if code, out, errs := run(t, "", "vulndb", "update"); code != 2 || !strings.Contains(errs, "feed kev") || !strings.Contains(out, "maven") || strings.Contains(out, "kev") {
		t.Errorf("a feed that fails: %d %q %q", code, out, errs)
	}
	srv.Lock()
	delete(srv.Fail, "/kev.json")
	srv.Unlock()

	// The server updates by itself what was not checked.
	write(strings.Replace(conf, "vulndb: {", "vulndb: {update_every: 24h, ", 1))
	ctx, cancel := context.WithCancel(context.Background())
	var log buffer
	done := make(chan int, 1)
	go func() {
		done <- (&CLI{Stdin: strings.NewReader(""), Stdout: &log, Stderr: &log}).Run(ctx, []string{"serve"})
	}()
	for deadline := time.Now().Add(15 * time.Second); !strings.Contains(log.String(), "feed=kev"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no update:\n%s", log.String())
		}
	}
	cancel()
	if code := <-done; code != 0 || strings.Contains(log.String(), "feed=maven") {
		t.Errorf("exit %d:\n%s", code, log.String())
	}
	if code, out, _ := run(t, "", "vulndb", "status"); code != 0 || !strings.Contains(out, "kev") || !strings.Contains(out, "2026-12-20T10:00:00Z") {
		t.Errorf("status: %d %q", code, out)
	}
	write("nope: 1")
	for _, c := range []string{"update", "status"} {
		if code, _, _ := run(t, "", "vulndb", c); code != 2 {
			t.Errorf("%s with a broken configuration: %d", c, code)
		}
	}
}
