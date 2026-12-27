// Package version holds the build version, set with -ldflags at release time.
package version

import "runtime/debug"

// Set with -ldflags "-X github.com/joeg-ita/chark/internal/version.Version=v1.2.3".
var (
	Version = "dev"
	Commit  = ""
)

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		Version, Commit = resolve(Version, Commit, bi)
	}
}

// resolve fills the version and commit from the build information, unless the version was
// set at link time.
func resolve(version, commit string, bi *debug.BuildInfo) (string, string) {
	if version != "dev" {
		return version, commit
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		version = v
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && commit == "" {
			commit = s.Value
		}
	}
	return version, commit
}
