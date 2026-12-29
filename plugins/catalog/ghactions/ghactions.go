// Package ghactions catalogs the actions that the workflows of GitHub run. They are not in the
// program, but they build it.
package ghactions

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "github-actions"

const maxSize = 4 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool {
	if e := f.Ext(); e != ".yml" && e != ".yaml" {
		return false
	}
	dir := path.Dir(f.Path)
	return dir == ".github/workflows" || strings.HasSuffix(dir, "/.github/workflows") || f.Name() == "action.yml" || f.Name() == "action.yaml"
}

var (
	// owner/repository/directory@version.
	usesRe    = regexp.MustCompile(`^([\w.-]+)/([\w.-]+)(/[^@\s]+)?@(\S+)$`)
	versionRe = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$`)
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// The version that is written beside a commit: "# v4.1.2", "# tag=v4.1.2".
	commentRe = regexp.MustCompile(`(?:^|[\s=@])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\s|$)`)
)

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", f.Name(), err)
	}
	part := &model.Partial{}
	seen := map[string]bool{}
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if depth > 20 { // a workflow has less than ten
			return
		}
		for i, c := range n.Content {
			if n.Kind != yaml.MappingNode || i%2 == 1 {
				walk(c, depth+1)
				continue
			}
			value := n.Content[i+1]
			if c.Value != "uses" || value.Kind != yaml.ScalarNode {
				continue
			}
			comp := action(f, value.Value, value.LineComment)
			if comp == nil || seen[comp.PURL] {
				continue
			}
			seen[comp.PURL] = true
			part.AddComponent(comp)
		}
	}
	walk(&doc, 0)
	return part, nil
}

// action returns the component of a step; nil for a directory of the repository, or an image.
func action(f plugin.FileInfo, uses, comment string) *model.Component {
	m := usesRe.FindStringSubmatch(uses)
	if m == nil || m[1] == "." || m[1] == ".." {
		return nil
	}
	owner, repo, ref := strings.ToLower(m[1]), strings.ToLower(m[2]), m[4]
	c := &model.Component{
		Type: model.TypeLibrary, Ecosystem: "github", Group: owner, Name: repo, Scope: model.ScopeExcluded,
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: model.IDManifest, Confidence: 0.9, Evidence: f.Name()},
		Properties: map[string]string{"github:ref": ref},
	}
	if v := versionRe.FindStringSubmatch(ref); v != nil {
		c.Version = v[1]
	} else if v := commentRe.FindStringSubmatch(comment); v != nil && commitRe.MatchString(ref) {
		c.Version, c.Identified.Confidence = v[1], 0.7
	}
	version := c.Version
	if version != "" {
		version = "v" + version
	}
	c.PURL = packageurl.NewPackageURL(packageurl.TypeGithub, owner, repo, version, nil, "").ToString()
	return c
}
