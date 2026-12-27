// Package glob matches the exclude patterns, in the same way in the client and in the engine.
package glob

import (
	"path"
	"strings"
)

// Match reports whether the slash-separated path p matches one of the patterns. A pattern
// without "/" matches a file or directory name at any level; "dir/**" matches everything
// under dir.
func Match(patterns []string, p string) bool {
	base := path.Base(p)
	for _, pat := range patterns {
		switch {
		case strings.HasSuffix(pat, "/**"):
			dir := strings.TrimSuffix(pat, "/**")
			if p == dir || strings.HasPrefix(p, dir+"/") {
				return true
			}
		case strings.Contains(pat, "/"):
			if ok, _ := path.Match(pat, p); ok {
				return true
			}
		default:
			if ok, _ := path.Match(pat, base); ok {
				return true
			}
		}
	}
	return false
}
