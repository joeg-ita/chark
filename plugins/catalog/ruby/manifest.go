package ruby

import (
	"path"
	"regexp"
	"strings"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

var (
	// gem "rails", "7.1.2", ">= 1", and s.add_dependency("rack", "~> 3.0"). The files are
	// programs: what they compute is not seen.
	gemRe      = regexp.MustCompile(`^\s*(?:gem|\w+\.add_(runtime_|development_)?dependency)[\s(]+["']([A-Za-z0-9][\w.-]*)["'](?:\.freeze)?(.*)$`)
	argumentRe = regexp.MustCompile(`^\s*,\s*\[?\s*["']([^"']*)["'](?:\.freeze)?`)
	exactRe    = regexp.MustCompile(`^=?\s*(\d+(?:\.[0-9A-Za-z]+)+)$`)
	groupRe    = regexp.MustCompile(`^\s*group\s*\(?(.*?)\)?\s+do\b`)
	inlineRe   = regexp.MustCompile(`(?:\bgroups?:|:groups?\s*=>)\s*(\[[^\]]*\]|:\w+)`)
	localRe    = regexp.MustCompile(`\bpath:|:path\s*=>`)
	blockRe    = regexp.MustCompile(`\bdo\b(?:\s*\|[^|]*\|)?\s*$|^\s*(?:if|unless|case|begin|def)\b`)
	endRe      = regexp.MustCompile(`^\s*end\b`)
	symbolRe   = regexp.MustCompile(`:(\w+)`)
)

// isDevelopment reports whether all the groups are not for who uses the program.
func isDevelopment(groups string) bool {
	all := symbolRe.FindAllStringSubmatch(groups, -1)
	for _, g := range all {
		if g[1] != "development" && g[1] != "test" {
			return false
		}
	}
	return len(all) > 0
}

// catalogManifest lists what a project without a lock file asks for.
func catalogManifest(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	names := []string{"Gemfile.lock", "gems.locked"}
	// The lock of a directory above is also for the gems that it takes from the repository.
	if locks.Covered(in.Tree(), path.Dir(f.Path), names, "Gemfile.lock", "PATH\n  remote: ") {
		return nil, nil
	}
	part := &model.Partial{}
	var blocks []bool // whether each open block is only for the development
	for _, line := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(line); t == "" || t[0] == '#' {
			continue
		}
		if endRe.MatchString(line) {
			blocks = blocks[:max(0, len(blocks)-1)]
			continue
		}
		development := len(blocks) > 0 && blocks[len(blocks)-1]
		if m := gemRe.FindStringSubmatch(line); m != nil && !localRe.MatchString(m[3]) {
			var asked []string
			rest := m[3]
			for {
				a := argumentRe.FindStringSubmatch(rest)
				if a == nil {
					break
				}
				asked = append(asked, a[1])
				rest = rest[len(a[0]):]
			}
			version, confidence := "", 0.4
			if len(asked) == 1 {
				if x := exactRe.FindStringSubmatch(asked[0]); x != nil {
					version, confidence = x[1], 0.8
				}
			}
			c := component(f, m[2], version, "", confidence)
			c.Identified.Method = model.IDManifest
			if version == "" {
				c.Properties = map[string]string{locks.Unresolved: strings.Join(asked, ", ")}
			}
			c.Scope = "required"
			if g := inlineRe.FindStringSubmatch(m[3]); development || m[1] == "development_" || g != nil && isDevelopment(g[1]) {
				c.Scope = model.ScopeExcluded
			}
			part.AddComponent(c)
		}
		if g := groupRe.FindStringSubmatch(line); g != nil {
			blocks = append(blocks, development || isDevelopment(g[1]))
		} else if blockRe.MatchString(line) {
			blocks = append(blocks, development)
		}
	}
	return part, locks.Missing(f.Path, len(part.Components))
}
