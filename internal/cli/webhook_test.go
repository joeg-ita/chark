package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/api"
)

func TestWebhookCommands(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	write(t, key, strings.Repeat("0a", 32))
	server(t, "secrets_key_file: "+key+"\n")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	if out := ok(t, "https://127.0.0.1:1/hunter2\n", "webhook", "set", "app"); !strings.HasPrefix(out, "whsec_") || strings.Count(out, "\n") != 1 {
		t.Errorf("only the secret goes to stdout: %q", out)
	}
	if out := ok(t, "", "webhook", "set", "app", "--keep-url", "--threshold", "kev"); out != "" {
		t.Errorf("%q", out)
	}
	if out := ok(t, "", "webhook", "list"); !strings.Contains(out, "127.0.0.1:1") || !strings.Contains(out, "kev") || strings.Contains(out, "hunter2") {
		t.Errorf("%s", out)
	}
	var w api.Webhook
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "webhook", "set", "app", "--keep-url", "--new-secret")), &w); err != nil || w.Secret == "" {
		t.Errorf("%+v, %v", w, err)
	}
	refused(t, "public address", "webhook", "test", "app")
	if out := ok(t, "", "webhook", "deliveries", "app"); !strings.Contains(out, "STATUS") {
		t.Errorf("%s", out)
	}
	refused(t, "", "webhook", "set", "new") // no URL
	refused(t, "invalid URL", "webhook", "set", "new", "--keep-url")
	ok(t, "", "webhook", "remove", "app")
	for _, c := range []string{"test", "remove", "deliveries"} {
		refused(t, "not found", "webhook", c, "app")
	}
}
