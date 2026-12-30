// Package engine runs a scan: it opens the target with a Source, visits the tree once
// (nested archives included), hands every file to the matching catalogers and detectors,
// then runs the analyzers on the complete graph.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// RootID is the ID of the component that represents the scan target.
const RootID = "root"

// Options of a single scan.
type Options struct {
	// Target is the path (or reference) to scan.
	Target string
	// Source forces a source plugin by name ("" = automatic choice).
	Source string
	// Name and Input, if set, are reported instead of those of the target, which may be a
	// temporary path.
	Name, Input string
	// TempDir is where the temporary files are created ("" = the default of the system).
	TempDir string
	// Describe, if set, adds to the scan what is known of the target.
	Describe func(*model.Scan)
	// Match, if set, looks for the vulnerabilities of the components, before the analyzers.
	Match func(context.Context, *model.Scan) error
}

// Engine runs scans with the active plugins of a registry.
type Engine struct {
	reg    *plugin.Registry
	cfg    config.Scan
	logger *slog.Logger
}

// New creates an engine.
func New(reg *plugin.Registry, cfg config.Scan, logger *slog.Logger) *Engine {
	if cfg.Parallelism <= 0 {
		cfg.Parallelism = runtime.GOMAXPROCS(0)
	}
	return &Engine{reg: reg, cfg: cfg, logger: logger}
}

// Run scans a target.
func (e *Engine) Run(ctx context.Context, opts Options) (*model.Scan, error) {
	start := time.Now()
	src, err := e.source(opts)
	if err != nil {
		return nil, err
	}
	tree, name, err := src.Open(ctx, opts.Target)
	if err != nil {
		return nil, fmt.Errorf("opening %s with source %q: %w", opts.Target, src.Name(), err)
	}
	defer tree.Close()
	input := opts.Target
	if opts.Name != "" {
		name = opts.Name
	}
	if opts.Input != "" {
		input = opts.Input
	}

	scan := model.New()
	scan.Metadata.StartedAt = start.UTC().Truncate(time.Second)
	scan.Metadata.Tool = model.Tool{Name: "chark", Version: version.Version}
	scan.Metadata.Target = model.Target{Input: input, Source: src.Name(), Name: name, Root: RootID}
	if h, err := fileSHA256(opts.Target); err == nil {
		scan.Metadata.Target.Hashes = map[string]string{"SHA-256": h}
	}
	for _, n := range e.reg.Active() {
		p, _ := e.reg.Get(n)
		scan.Metadata.Plugins = append(scan.Metadata.Plugins, model.PluginInfo{Name: n, Kinds: plugin.Kinds(p)})
	}

	v := &visitor{
		ctx:        ctx,
		cfg:        e.cfg,
		logger:     e.logger,
		scan:       scan,
		tempDir:    opts.TempDir,
		catalogers: plugin.Of[plugin.Cataloger](e.reg),
		detectors:  plugin.Of[plugin.CryptoDetector](e.reg),
		sem:        make(chan struct{}, e.cfg.Parallelism),
		archiveExt: archiveExtensions(e.cfg.ArchiveExtensions),
	}
	v.walk(tree, "", 0)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	v.sources.warn(scan)
	scan.Metadata.Modules = slices.Sorted(maps.Keys(v.modules))
	scan.Metadata.Stats = model.Stats{
		Files:    int(v.files.Load()),
		Archives: int(v.archives.Load()),
		Bytes:    v.bytes.Load(),
		Skipped:  int(v.skipped.Load()),
	}

	addRoot(scan)
	if opts.Describe != nil {
		opts.Describe(scan)
	}
	linkContainment(scan, v.installed)
	dropTrusted(scan, v.installed)
	linkCrypto(scan)
	if e.cfg.MarkTests {
		markTests(scan)
	}
	scan.Normalize() // the files are read in parallel: the analyzers must not see in which order
	if opts.Match != nil {
		if err := opts.Match(ctx, scan); err != nil {
			return nil, err
		}
	}
	if err := e.analyze(ctx, scan); err != nil {
		return nil, err
	}
	scan.Normalize()
	scan.Metadata.Duration = time.Since(start).Round(time.Millisecond).Seconds()
	return scan, nil
}

// source returns the source forced by the options or the one with the highest confidence.
func (e *Engine) source(opts Options) (plugin.Source, error) {
	sources := plugin.Of[plugin.Source](e.reg)
	if opts.Source != "" {
		for _, s := range sources {
			if s.Name() == opts.Source {
				return s, nil
			}
		}
		return nil, fmt.Errorf("source %q is not active", opts.Source)
	}
	var best plugin.Source
	bestConf := -1
	for _, s := range sources {
		if c, ok := s.Detect(opts.Target); ok && c > bestConf {
			best, bestConf = s, c
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no active source can open %q", opts.Target)
	}
	return best, nil
}

// analyze runs the analyzers in an order that honors Requires/Provides.
func (e *Engine) analyze(ctx context.Context, scan *model.Scan) error {
	ordered, err := orderAnalyzers(plugin.Of[plugin.Analyzer](e.reg))
	if err != nil {
		return err
	}
	for _, a := range ordered {
		if err := a.Analyze(ctx, scan); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			scan.Warn(a.Name(), "", err.Error())
		}
	}
	return nil
}

// orderAnalyzers sorts topologically: an analyzer runs after those providing what it
// requires. Capabilities nobody provides (e.g. "components", filled by the visit) are
// considered available.
func orderAnalyzers(in []plugin.Analyzer) ([]plugin.Analyzer, error) {
	providers := map[string][]string{}
	for _, a := range in {
		for _, p := range a.Provides() {
			providers[p] = append(providers[p], a.Name())
		}
	}
	byName := map[string]plugin.Analyzer{}
	for _, a := range in {
		byName[a.Name()] = a
	}
	var out []plugin.Analyzer
	state := map[string]int{} // 1 = visiting, 2 = done
	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("analyzers: dependency cycle through %q", name)
		case 2:
			return nil
		}
		state[name] = 1
		for _, req := range byName[name].Requires() {
			for _, dep := range providers[req] {
				if dep != name {
					if err := visit(dep); err != nil {
						return err
					}
				}
			}
		}
		state[name] = 2
		out = append(out, byName[name])
		return nil
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if err := visit(n); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// addRoot adds the component representing the target.
func addRoot(scan *model.Scan) {
	root := &model.Component{
		ID:         RootID,
		Type:       model.TypeApplication,
		Name:       scan.Metadata.Target.Name,
		Hashes:     scan.Metadata.Target.Hashes,
		Locations:  []string{"."},
		FoundBy:    "chark",
		Identified: model.Identification{Method: model.IDFilename, Confidence: 1},
	}
	scan.Components = append(scan.Components, root)
}

// linkContainment adds "contains" relationships: a component is contained by the component
// found at the location of its nearest enclosing archive, otherwise by the root.
// Components with an explicit container (an incoming "contains" or "dependsOn" relationship
// added by the cataloger) keep it and are not linked again. installed has the locations of the
// files of the packages of the operating system.
func linkContainment(scan *model.Scan, installed map[string]string) {
	at := map[string]string{} // location → ID of the component identifying that file
	for _, c := range scan.Components {
		if c.ID == RootID || c.Identified.Method == model.IDManifest {
			continue
		}
		for _, l := range c.Locations {
			if prev, ok := at[l]; !ok || c.ID < prev {
				at[l] = c.ID
			}
		}
	}
	hasParent := map[string]bool{}
	for _, r := range scan.Relationships {
		if r.Type == model.RelContains || r.Type == model.RelDependsOn {
			hasParent[r.To] = true
		}
	}
	for _, c := range scan.Components {
		if c.ID == RootID {
			continue
		}
		parent := RootID
		outer, _, _ := strings.Cut(firstLoc(c), model.LocationSep)
		// The database of the packages is itself a file of one of them.
		if owner := installed[outer]; owner != "" && !c.OfSystem() {
			parent = owner
			if c.Properties == nil {
				c.Properties = map[string]string{}
			}
			c.Properties[model.PropInstalledBy] = owner
		}
		if hasParent[c.ID] {
			continue
		}
		for loc := model.ParentLocation(firstLoc(c)); loc != ""; loc = model.ParentLocation(loc) {
			if id, ok := at[loc]; ok && id != c.ID {
				parent = id
				break
			}
		}
		scan.Relationships = append(scan.Relationships, model.Relationship{From: parent, To: c.ID, Type: model.RelContains})
	}
}

// PropTrusted is the property of the target with the number of the certificates and public keys
// left out by dropTrusted.
const PropTrusted = "crypto.trustedByDistribution"

// dropTrusted removes the certificates and the public keys that come with the packages of the
// operating system, as those of the public authorities: hundreds, that are not of the target
// and that the distribution replaces. The private keys stay.
func dropTrusted(scan *model.Scan, installed map[string]string) {
	gone := map[string]bool{}
	for _, a := range scan.CryptoAssets {
		if a.AssetType != model.AssetCertificate && (a.Material == nil || a.Material.Type != model.MaterialPublicKey) {
			continue
		}
		gone[a.ID] = slices.ContainsFunc(a.Evidence, func(e model.Evidence) bool { return installed[e.Location] != "" })
	}
	n := 0
	scan.CryptoAssets = slices.DeleteFunc(scan.CryptoAssets, func(a *model.CryptoAsset) bool {
		if gone[a.ID] {
			n++
		}
		return gone[a.ID]
	})
	if n == 0 {
		return
	}
	scan.Relationships = slices.DeleteFunc(scan.Relationships, func(r model.Relationship) bool { return gone[r.From] || gone[r.To] })
	// The algorithms that were there only because of them.
	used := map[string]bool{}
	for _, r := range scan.Relationships {
		used[r.To] = true
	}
	scan.CryptoAssets = slices.DeleteFunc(scan.CryptoAssets, func(a *model.CryptoAsset) bool {
		return a.AssetType == model.AssetAlgorithm && len(a.Evidence) == 0 && !used[a.ID]
	})
	if root := scan.Component(RootID); root != nil {
		if root.Properties == nil {
			root.Properties = map[string]string{}
		}
		root.Properties[PropTrusted] = strconv.Itoa(n)
	}
}

// linkCrypto adds "uses" relationships: a crypto asset is used by the component of the file
// where it was found, or of the nearest enclosing archive, otherwise by the root.
func linkCrypto(scan *model.Scan) {
	if len(scan.CryptoAssets) == 0 {
		return
	}
	dependency := map[string]bool{}
	for _, r := range scan.Relationships {
		if r.Type == model.RelDependsOn {
			dependency[r.To] = true
		}
	}
	// Several components can be in a file, as the modules of a Go binary: the one that the
	// others are dependencies of is the file itself.
	at := map[string]*model.Component{}
	for _, c := range scan.Components {
		for _, l := range c.Locations {
			if prev := at[l]; prev == nil || dependency[prev.ID] && !dependency[c.ID] || dependency[prev.ID] == dependency[c.ID] && c.ID < prev.ID {
				at[l] = c
			}
		}
	}
	seen := map[model.Relationship]bool{}
	for _, a := range scan.CryptoAssets {
		for _, e := range a.Evidence {
			user := RootID
			for loc := e.Location; loc != ""; loc = model.ParentLocation(loc) {
				if c := at[loc]; c != nil {
					user = c.ID
					break
				}
			}
			r := model.Relationship{From: user, To: a.ID, Type: model.RelUses}
			if !seen[r] {
				seen[r] = true
				scan.Relationships = append(scan.Relationships, r)
			}
		}
	}
}

// markTests tells what is only in the tests of the target, that nobody ships. In a system the
// names of the directories mean something else: /usr/lib/python3/test is installed.
func markTests(scan *model.Scan) {
	if slices.ContainsFunc(scan.Components, (*model.Component).OfSystem) {
		return
	}
	test := func(location string) bool {
		outer, _, _ := strings.Cut(location, model.LocationSep)
		return srclang.Test(outer)
	}
	mark := func(p *map[string]string) {
		if *p = maps.Clone(*p); *p == nil {
			*p = map[string]string{}
		}
		(*p)[model.PropTest] = "true"
	}
	for _, c := range scan.Components {
		if c.ID != RootID && len(c.Locations) > 0 && !slices.ContainsFunc(c.Locations, func(l string) bool { return !test(l) }) {
			mark(&c.Properties)
			c.Scope = model.ScopeExcluded
		}
	}
	for _, a := range scan.CryptoAssets {
		if len(a.Evidence) > 0 && !slices.ContainsFunc(a.Evidence, func(e model.Evidence) bool { return !test(e.Location) }) {
			mark(&a.Properties)
		}
	}
}

func firstLoc(c *model.Component) string {
	if len(c.Locations) == 0 {
		return ""
	}
	return c.Locations[0]
}

func fileSHA256(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// defaultArchiveExt are the extensions opened as zip archives.
var defaultArchiveExt = []string{
	".jar", ".war", ".ear", ".sar", ".rar", ".par", ".jpi", ".hpi", ".kar", ".nar",
	".zip", ".whl", ".egg", ".nupkg", ".apk", ".aar",
}

func archiveExtensions(extra []string) map[string]bool {
	m := map[string]bool{}
	for _, e := range defaultArchiveExt {
		m[e] = true
	}
	for _, e := range extra {
		e = strings.ToLower(e)
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		m[e] = true
	}
	return m
}

// counters shared by the visit.
type counters struct {
	files, archives, skipped atomic.Int64
	bytes, nestedBytes       atomic.Int64
}

type visitor struct {
	counters
	ctx        context.Context
	cfg        config.Scan
	logger     *slog.Logger
	scan       *model.Scan
	tempDir    string
	catalogers []plugin.Cataloger
	detectors  []plugin.CryptoDetector
	sem        chan struct{}
	archiveExt map[string]bool
	totalWarn  sync.Once
	sources    sources

	mu        sync.Mutex
	installed map[string]string // location → ID of the package with the file
	modules   map[string]bool   // the directories with a manifest
}

// module records the directory of a manifest.
func (v *visitor) module(location string) {
	dir := srclang.Directory(location)
	if dir == "" || !srclang.Manifest(location) {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.modules == nil {
		v.modules = map[string]bool{}
	}
	v.modules[dir] = true
}

// merge adds what a plugin found.
func (v *visitor) merge(p *model.Partial) {
	v.scan.Merge(p)
	if p == nil || len(p.Files) == 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.installed == nil {
		v.installed = map[string]string{}
	}
	for l, id := range p.Files {
		if prev, ok := v.installed[l]; !ok || id < prev { // the order of the files must not matter
			v.installed[l] = id
		}
	}
}
