// Package version holds the build version, set with -ldflags at release time.
package version

import "runtime/debug"

// Set with -ldflags "-X github.com/joeg-ita/chark/internal/version.Version=v1.2.3".
var (
	Version = "dev"
	Commit  = ""
)

func init() {
	if Version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			Version = v
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && Commit == "" {
				Commit = s.Value
			}
		}
	}
}
