package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/pkg/api"
)

// What the server found by itself is seen as any other scan.
func TestRecheckedScan(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	write(t, "requirements.txt", "django==4.2.7\n")
	ok(t, "", "scan", "requirements.txt")
	list := func() (out []api.Scan) {
		t.Helper()
		if err := json.Unmarshal([]byte(ok(t, "", "--json", "scans", "list")), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := list()[0]
	if first.CheckedAt == nil || first.RecheckOf != "" {
		t.Errorf("%+v", first)
	}
	ctx := context.Background()
	st, err := postgres.Open(ctx, os.Getenv(config.DatabaseURLEnv), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	result, err := st.ScanResult(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinishRecheck(ctx, first.ID, 1, time.Now(), &store.ScanOutcome{Vulnerabilities: []byte(`{"high":1}`), Result: result}, "chark-server"); err != nil {
		t.Fatal(err)
	}
	again := list()[0]
	if again.RecheckOf != first.ID || again.CreatedBy.Kind != "system" || again.CreatedBy.Name != "chark-server" {
		t.Errorf("%+v", again)
	}
	if out := ok(t, "", "scans", "show", again.ID); !strings.Contains(out, first.ID) || !strings.Contains(out, "checked") || !strings.Contains(out, "1 high") {
		t.Errorf("show:\n%s", out)
	}
	if out := ok(t, "", "report", again.ID); !strings.Contains(out, "django") {
		t.Errorf("report:\n%s", out)
	}
	ok(t, "", "diff", first.ID, again.ID)
	ok(t, "", "scans", "delete", first.ID)
	if out := ok(t, "", "scans", "show", again.ID); !strings.Contains(out, first.ID) {
		t.Errorf("the scan of before was deleted, but its ID is still known:\n%s", out)
	}
}
