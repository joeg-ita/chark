package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadClient(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("HOME", filepath.Join(dir, "home")) // macOS does not look at the other
	user, err := os.UserConfigDir()
	if err != nil || !strings.HasPrefix(user, dir) {
		t.Fatalf("the configuration is that of the user: %s, %v", user, err)
	}
	if c, err := LoadClient(""); err != nil || c.Path != "" || !slices.Equal(c.Exclude, DefaultExclude) {
		t.Errorf("without a file: %+v, %v", c, err)
	}
	write(t, filepath.Join(user, "chark", "chark.yml"), "server: https://user\n")
	if c, err := LoadClient(""); err != nil || c.Server != "https://user" || c.Local {
		t.Errorf("file of the user: %+v, %v", c, err)
	}
	write(t, FileName, "server: https://local\nproject: web\nexclude: [vendor]\n")
	if c, err := LoadClient(""); err != nil || c.Server != "https://local" || c.Project != "web" || !c.Local || !slices.Equal(c.Exclude, []string{"vendor"}) {
		t.Errorf("file of the directory: %+v, %v", c, err)
	}
	if c, err := LoadClient(FileName); err != nil || c.Local {
		t.Errorf("explicit file: %+v, %v", c, err)
	}
	for content, msg := range map[string]string{"token: x": "token", "scan: {max_depth: 1}": ServerFileName, "plugins: {npm: {}}": ServerFileName, "a: [": "yaml"} {
		write(t, "bad.yml", content)
		if _, err := LoadClient("bad.yml"); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v", content, err)
		}
	}
	if _, err := LoadClient("missing.yml"); err == nil {
		t.Error("missing file accepted")
	}
	write(t, "sample.yml", ClientSample)
	if c, err := LoadClient("sample.yml"); err != nil || c.Server != "" || !slices.Equal(c.Exclude, DefaultExclude) {
		t.Errorf("sample: %+v, %v", c, err)
	}
}
