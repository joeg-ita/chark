// Package gosymbols finds the cryptography linked in Go binaries, from the names of the
// functions. The names survive stripping, because the runtime needs them, and the linker drops
// the functions that nothing can call: an algorithm that is there can be reached, though maybe
// only through a part of a library that the program never uses, as with the old cipher suites
// of crypto/tls.
package gosymbols

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/gobin"
	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "go-crypto"

// Factory creates the plugin.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return detector{}, nil
}

type detector struct{}

func (detector) Name() string  { return Name }
func (detector) Offline() bool { return true }

func (detector) Match(f plugin.FileInfo) bool {
	return gobin.Match(f)
}

func (detector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	ra, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	names, _ := gobin.Functions(ra)
	if names == nil {
		return nil, nil // not a Go binary
	}
	p := &model.Partial{}
	type key struct{ alg, pkg string }
	first := map[key]string{} // one function is enough for each package
	assets := map[string]*model.CryptoAsset{}
	loc := in.File().Location
	add := func(a *model.CryptoAsset, function string) {
		k := key{a.ID, gobin.Package(function)}
		if old, ok := first[k]; !ok || function < old {
			first[k] = function
		}
		assets[a.ID] = a
	}
	for _, f := range names {
		public := strings.TrimPrefix(f, "vendor/") // a copy in the standard library
		switch {
		case strings.HasPrefix(f, "crypto/tls.(*Conn)."):
			if a, ok := kb.TLS("TLS"); ok {
				add(a, f)
			}
		case strings.HasPrefix(f, "golang.org/x/crypto/ssh.New"):
			add(kb.SSHProtocol(), f)
		default:
			for _, a := range kb.Go(public) {
				add(a.Asset(), f)
			}
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(first), func(a, b key) int { return strings.Compare(a.alg+a.pkg, b.alg+b.pkg) }) {
		a := *assets[k.alg]
		a.Evidence = []model.Evidence{{Location: loc, Symbol: gobin.Shorten(first[k]), Context: model.EvidenceLinked, FoundBy: Name}}
		p.AddAsset(&a)
	}
	return p, nil
}

// Requires implements plugin.Analyzer.
func (detector) Requires() []string { return []string{"components"} }

// Provides implements plugin.Analyzer.
func (detector) Provides() []string { return []string{"crypto-providers"} }

// Analyze links the algorithms of a binary to the module that has their code: only when the
// components are all known.
func (detector) Analyze(_ context.Context, s *model.Scan) error {
	modules := map[string][]*model.Component{} // by location
	for _, c := range s.Components {
		if c.Ecosystem == "golang" && len(c.Locations) > 0 {
			modules[c.Locations[0]] = append(modules[c.Locations[0]], c)
		}
	}
	p := &model.Partial{}
	for _, a := range s.CryptoAssets {
		for _, e := range a.Evidence {
			if e.FoundBy != Name {
				continue
			}
			if c := owner(modules[e.Location], gobin.Package(e.Symbol)); c != nil {
				p.Relate(c.ID, a.ID, model.RelProvides)
			}
		}
	}
	s.Merge(p)
	return nil
}

func owner(modules []*model.Component, pkg string) *model.Component {
	first, _, _ := strings.Cut(pkg, "/")
	std := !strings.Contains(first, ".")
	var best *model.Component
	for _, c := range modules {
		if std && c.Name == "stdlib" {
			return c
		}
		if (pkg == c.Name || strings.HasPrefix(pkg, c.Name+"/")) && (best == nil || len(c.Name) > len(best.Name)) {
			best = c
		}
	}
	return best
}
