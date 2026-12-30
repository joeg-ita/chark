package app

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

var quiet = slog.New(slog.DiscardHandler)

func TestBuiltinsActivateByDefault(t *testing.T) {
	reg := NewPlugins()
	if err := Activate(reg, config.Default(), Selection{}, quiet); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reg.Active(), reg.Registered()) {
		t.Errorf("active %v, registered %v", reg.Active(), reg.Registered())
	}
	for _, n := range reg.Active() {
		p, _ := reg.Get(n)
		info, _ := reg.Info(n)
		if len(plugin.Kinds(p)) == 0 || info.Description == "" {
			t.Errorf("%s: no kind or no description", n)
		}
	}
}

func TestSelectionPrecedence(t *testing.T) {
	cfg := config.Default()
	cfg.Plugins["java"] = map[string]any{"enabled": false}
	cfg.Plugins["npm"] = map[string]any{"enabled": false}
	reg := NewPlugins()
	if err := Activate(reg, cfg, Selection{Enable: []string{"npm"}, Disable: []string{"python"}}, quiet); err != nil {
		t.Fatal(err)
	}
	active := reg.Active()
	if slices.Contains(active, "java") || slices.Contains(active, "python") || !slices.Contains(active, "npm") {
		t.Errorf("active = %v", active)
	}
}

func TestActivateErrors(t *testing.T) {
	cfg := config.Default()
	cfg.Plugins["ghost"] = map[string]any{}
	err := Activate(NewPlugins(), cfg, Selection{Enable: []string{"nope"}, Disable: []string{"nada"}}, quiet)
	for _, n := range []string{"ghost", "nope", "nada"} {
		if err == nil || !strings.Contains(err.Error(), n) {
			t.Errorf("%s not reported: %v", n, err)
		}
	}
	cfg = config.Default()
	cfg.Plugins["npm"] = map[string]any{"wrong_option": true}
	if err := Activate(NewPlugins(), cfg, Selection{}, quiet); err == nil || !strings.Contains(err.Error(), "wrong_option") {
		t.Errorf("invalid plugin option: %v", err)
	}
}

func TestNewEngineScans(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("django==4.2.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	reg := NewPlugins()
	if err := Activate(reg, cfg, Selection{}, quiet); err != nil {
		t.Fatal(err)
	}
	s, err := NewEngine(reg, cfg, quiet).Run(context.Background(), engine.Options{Target: dir})
	if err != nil || len(s.Components) != 2 {
		t.Errorf("scan = %+v, %v", s, err)
	}
}

// From a call in a repository to the version of the library to upgrade to, with the real plugins.
func TestPlanNamesTheLibrary(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"svc/requirements.txt": "cryptography==41.0.0\n",
		"web/package.json":     `{"dependencies": {"node-forge": "1.3.1"}}`,
		"web/sign.js":          "const forge = require('node-forge');\nforge.pki.rsa.generateKeyPair({bits: 2048});\n",
		"top.py":               "import hashlib\nhashlib.md5()\n",
		"svc/src/key.py":       "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
	} {
		f := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reg := NewPlugins()
	if err := Activate(reg, config.Default(), Selection{}, quiet); err != nil {
		t.Fatal(err)
	}
	s, err := NewEngine(reg, config.Default(), quiet).Run(context.Background(), engine.Options{Target: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Metadata.Modules, []string{"svc", "web"}) {
		t.Errorf("modules = %q", s.Metadata.Modules)
	}
	steps := map[string]model.PQCStep{}
	for _, st := range s.PQC.Plan {
		steps[st.Module] = st
	}
	if len(s.PQC.Plan) != 3 || len(steps) != 3 || len(steps["svc"].Libraries) != 1 {
		t.Fatalf("plan = %+v", s.PQC.Plan)
	}
	if web := steps["web"]; len(web.Libraries) != 1 || strings.Contains(strings.Join(web.How, "\n"), "cryptography") {
		t.Errorf("web = %+v", web)
	}
	if top := steps[""]; !top.Classical || top.Libraries != nil {
		t.Errorf("top = %+v", top)
	}
	st := steps["svc"]
	if c := s.Component(st.Libraries[0]); c == nil || c.Name != "cryptography" {
		t.Errorf("library = %+v", c)
	}
	if len(st.How) != 1 || !strings.HasPrefix(st.How[0], "cryptography 41.0.0: upgrade to 49.0.0 for ML-KEM-768") {
		t.Errorf("how = %q", st.How)
	}
}
