package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsWithEmptyFile(t *testing.T) {
	c, err := Parse([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.MaxDepth != 8 || c.Scan.MaxNestedSize != 1<<30 {
		t.Errorf("defaults = %+v", c.Scan)
	}
}

func TestSampleParses(t *testing.T) {
	c, err := Parse([]byte(Sample))
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.MaxFileSize != 512<<20 || !c.PluginEnabled("python", true) {
		t.Errorf("sample = %+v", c)
	}
}

func TestUnknownKey(t *testing.T) {
	_, err := Parse([]byte("scan:\n  max_dpth: 3\n"))
	if err == nil || !strings.Contains(err.Error(), "max_dpth") {
		t.Errorf("err = %v", err)
	}
}

func TestPluginConfig(t *testing.T) {
	c, err := Parse([]byte("plugins:\n  npm:\n    enabled: false\n    include_dev: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.PluginEnabled("npm", true) || !c.PluginEnabled("java", true) {
		t.Error("enabled flags wrong")
	}
	pc := c.PluginConfig("npm")
	if _, ok := pc["enabled"]; ok || pc["include_dev"] != false {
		t.Errorf("plugin config = %v", pc)
	}
	if _, err := Parse([]byte("plugins:\n  npm:\n    enabled: maybe\n")); err == nil {
		t.Error("non-boolean enabled accepted")
	}
}

func TestByteSize(t *testing.T) {
	for in, want := range map[string]ByteSize{"1024": 1024, "1KiB": 1024, "2 MiB": 2 << 20, "1GB": 1e9, "10B": 10} {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "MiB", "-1", "1.5GiB", "abc"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) accepted", bad)
		}
	}
}

func TestLoadExplicitMissing(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yml")); err == nil {
		t.Error("missing explicit file accepted")
	}
}

func TestLoadFromCwd(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	if err := os.WriteFile(FileName, []byte("scan:\n  max_depth: 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.MaxDepth != 2 || c.Path != FileName {
		t.Errorf("loaded %+v from %q", c.Scan, c.Path)
	}
}
