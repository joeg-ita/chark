// Package locks says whether a manifest has a lock file, which is read instead of it: only a
// lock file has the versions, and the dependencies of the dependencies.
package locks

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/srclang"
)

// Unresolved is the property of a component whose version is not in the manifest that asks for
// it, with what the manifest says.
const Unresolved = "chark:unresolved"

// Here reports whether a directory has one of the files.
func Here(tree fs.FS, dir string, names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		st, err := fs.Stat(tree, path.Join(dir, n))
		return err == nil && st.Mode().IsRegular()
	})
}

// Covered reports whether the lock file of a manifest is there: beside it, or in the directory of
// a workspace that it is a part of. A directory above is one if its file has the marker.
func Covered(tree fs.FS, dir string, lockNames []string, file, marker string) bool {
	if Here(tree, dir, lockNames...) {
		return true
	}
	for dir != "." && dir != "/" && dir != "" {
		dir = path.Dir(dir)
		if !Here(tree, dir, lockNames...) {
			continue
		}
		if f, err := tree.Open(path.Join(dir, file)); err == nil {
			b, err := io.ReadAll(io.LimitReader(f, maxSize))
			f.Close()
			if err == nil && strings.Contains(string(b), marker) {
				return true
			}
		}
	}
	return false
}

const maxSize = 64 << 20

// Missing is the warning for the manifest of a project that has no lock file; nil if it asks for
// nothing, or is only for the tests.
func Missing(file string, dependencies int) error {
	if dependencies == 0 || srclang.Test(file) {
		return nil
	}
	return fmt.Errorf("no lock file: only the dependencies that %s names are listed, and those without an exact version are not checked for vulnerabilities", path.Base(file))
}

// Ours reports whether a manifest is of the project, and not of a copy of a dependency: what
// that one asks for was decided by who installed it.
func Ours(file string) bool { return !srclang.Dependency(file) }
