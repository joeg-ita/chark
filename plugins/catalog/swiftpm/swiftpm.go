// Package swiftpm catalogs the libraries that the Swift Package Manager and Xcode write in
// Package.resolved.
package swiftpm

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "swift"

const maxSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string                 { return Name }
func (cataloger) Offline() bool                { return true }
func (cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "Package.resolved" }

type pin struct {
	Identity string `json:"identity"`
	Kind     string `json:"kind"`
	Location string `json:"location"`
	Package  string `json:"package"`       // version 1
	URL      string `json:"repositoryURL"` // version 1
	State    struct {
		Revision string `json:"revision"`
		Version  string `json:"version"`
	} `json:"state"`
}

// scp is the short form of an address of SSH: git@github.com:apple/swift-nio.git.
var scp = regexp.MustCompile(`^(?:[\w.-]+@)?([\w.-]+\.[\w.-]+):([^/].*)$`)

// repository returns an address as the purls and the advisories write it: the host in lower case
// and the path, without what does not identify it. It is "" for a directory.
func repository(address string) string {
	s := address
	if _, rest, ok := strings.Cut(s, "://"); ok {
		if strings.HasPrefix(s, "file:") {
			return ""
		}
		host, path, _ := strings.Cut(rest, "/")
		host = host[strings.LastIndexByte(host, '@')+1:] // a user, or a token
		host, _, _ = strings.Cut(host, ":")
		s = host + "/" + path
	} else if m := scp.FindStringSubmatch(s); m != nil {
		s = m[1] + "/" + m[2]
	} else {
		return ""
	}
	host, path, _ := strings.Cut(s, "/")
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" || strings.ContainsAny(path, "?#") {
		return ""
	}
	return strings.ToLower(host) + "/" + path
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	var l struct {
		Pins   []pin `json:"pins"`
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"` // version 1
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing Package.resolved: %w", err)
	}
	f := in.File()
	part := &model.Partial{}
	for _, p := range append(l.Pins, l.Object.Pins...) {
		if strings.HasPrefix(p.Kind, "local") {
			continue // a part of the project
		}
		// A branch has only its commit: it is exact, but it cannot be compared.
		version := p.State.Version
		if version == "" {
			version = p.State.Revision
		}
		c := &model.Component{
			Type: model.TypeLibrary, Ecosystem: "swift", Name: p.Identity + p.Package, Version: version,
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		}
		// Those of a registry have an identity and no address: there is no purl for them.
		if repo := repository(p.Location + p.URL); repo != "" {
			i := strings.LastIndexByte(repo, '/')
			c.Group, c.Name = repo[:i], repo[i+1:]
			c.PURL = packageurl.NewPackageURL(packageurl.TypeSwift, c.Group, c.Name, version, nil, "").ToString()
		}
		if c.Name != "" {
			part.AddComponent(c)
		}
	}
	return part, nil
}
