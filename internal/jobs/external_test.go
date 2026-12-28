package jobs

import (
	"strings"
	"testing"
)

// A project can disable an external plugin like the others: its program is not even started.
func TestDisableExternalPlugin(t *testing.T) {
	f := setup(t, nil)
	cfg := *f.svc.Engine
	cfg.Plugins = map[string]map[string]any{"acme": {"external": map[string]any{"command": "/none", "sha256": strings.Repeat("0", 64)}}}
	f.svc.Engine = &cfg
	if _, err := registry(f.svc.Engine, nil, f.svc.logger); err == nil || !strings.Contains(err.Error(), "/none") {
		t.Errorf("a missing program: %v", err)
	}
	reg, err := registry(f.svc.Engine, []string{"acme", "removed-long-ago"}, f.svc.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if _, ok := reg.Get("acme"); ok {
		t.Error("disabled but active")
	}
}
