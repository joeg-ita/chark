package config

import (
	"strings"
	"testing"
)

func TestPluginConfig(t *testing.T) {
	s, err := loadServer(t, "plugins:\n  npm:\n    enabled: false\n    include_dev: false\n")
	if err != nil {
		t.Fatal(err)
	}
	c := s.Engine()
	if c.PluginEnabled("npm", true) || !c.PluginEnabled("java", true) {
		t.Error("enabled flags wrong")
	}
	pc := c.PluginConfig("npm")
	if _, ok := pc["enabled"]; ok || pc["include_dev"] != false {
		t.Errorf("plugin config = %v", pc)
	}
	for _, bad := range []string{"plugins:\n  npm:\n    enabled: maybe\n", "scan: {parallelism: -1}", "scan: {max_file_size: big}"} {
		if _, err := loadServer(t, bad); err == nil {
			t.Errorf("%q accepted", strings.TrimSpace(bad))
		}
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
