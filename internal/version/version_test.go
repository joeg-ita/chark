package version

import (
	"runtime/debug"
	"testing"
)

func TestResolve(t *testing.T) {
	bi := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: v},
			Settings: []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "vcs.revision", Value: "abc"}},
		}
	}
	cases := []struct {
		name, version, commit string
		bi                    *debug.BuildInfo
		wantVersion, wantHash string
	}{
		{"link time wins", "v1.0.0", "", bi("v9.9.9"), "v1.0.0", ""},
		{"module version", "dev", "", bi("v1.2.3"), "v1.2.3", "abc"},
		{"devel", "dev", "", bi("(devel)"), "dev", "abc"},
		{"no version", "dev", "", bi(""), "dev", "abc"},
		{"commit kept", "dev", "set", bi(""), "dev", "set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, h := resolve(c.version, c.commit, c.bi)
			if v != c.wantVersion || h != c.wantHash {
				t.Errorf("got %q %q, want %q %q", v, h, c.wantVersion, c.wantHash)
			}
		})
	}
}
