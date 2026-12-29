package vulndb

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

// staleAfter is the age of the data that gives a warning.
const staleAfter = 7 * 24 * time.Hour

// Matcher finds the vulnerabilities of a scan.
type Matcher struct {
	DB  Data
	Now func() time.Time
	// AsOf is the time of the data, if it is not the current one. See DB.AsOf.
	AsOf *time.Time
}

// pkg is a package at a version, with the components that are it.
type pkg struct {
	ecosystem, name, version string
	label                    string // name to show, if it is not the one of the records
	components               []string
	// own is set for a project of the target, known only from its manifest: nobody downloaded it
	// from the registry where the name can be of someone else.
	own bool
}

func own(c *model.Component) bool {
	return c.Type == model.TypeApplication && c.Identified.Method == model.IDManifest
}

func (p *pkg) shown() string { return cmp.Or(p.label, p.name) }

// hit is an advisory that affects a package.
type hit struct {
	Advisory
	pkg   *pkg
	fixed []string
}

// Match adds to the scan the vulnerabilities of its components.
func (m *Matcher) Match(ctx context.Context, s *model.Scan) error {
	feeds, err := m.DB.VulnFeeds(ctx)
	if err != nil {
		return fmt.Errorf("vulnerability database: %w", err)
	}
	info := &model.VulnDB{Feeds: []model.VulnFeed{}, AsOf: m.AsOf}
	if m.AsOf != nil {
		s.Warn("vulndb", "", "the vulnerabilities are those that this server knew on "+m.AsOf.UTC().Format(time.RFC3339)+", without EPSS scores")
	}
	loaded := map[string]Feed{}
	for _, f := range Summarize(feeds) {
		loaded[f.Name] = f
		info.Feeds = append(info.Feeds, model.VulnFeed{Name: f.Name, UpdatedAt: f.UpdatedAt})
	}
	if _, ok := loaded[KEV]; !ok {
		info.Unchecked = append(info.Unchecked, KEV)
	}
	s.Metadata.VulnDB = info

	byEcosystem, unnamed, development := packages(s)
	info.UncheckedComponents, info.NoneChecked = unnamed, !anyCompared(byEcosystem)
	if n := unnamed + development; n > 0 {
		text := fmt.Sprintf("%d components were not checked for vulnerabilities: their exact name or version is not known", n)
		if development > 0 {
			text += fmt.Sprintf(" (%d of them are only for development or tests)", development)
		}
		s.Warn("vulndb", "", text)
	}
	stale := func(f Feed, what string) {
		if age := m.Now().Sub(f.CheckedAt); age > staleAfter {
			s.Warn("vulndb", "", fmt.Sprintf("the vulnerability data for %s was last updated %d days ago", what, int(age.Hours()/24)))
		}
	}
	hits, unchecked, err := m.native(ctx, s, byEcosystem)
	if err != nil {
		return fmt.Errorf("vulnerability database: %w", err)
	}
	info.Unchecked = append(info.Unchecked, unchecked...)
	for _, eco := range slices.Sorted(maps.Keys(byEcosystem)) {
		if slices.Contains(nativeEcosystems, eco) {
			if f, ok := loaded[NVD]; ok {
				stale(f, eco)
			}
			continue
		}
		f, ok := loaded[eco]
		if !ok {
			info.Unchecked = append(info.Unchecked, eco)
			why := "no vulnerability data for the ecosystem " + eco
			if Ecosystems[eco] == "" {
				why = "no source of vulnerabilities covers the ecosystem " + eco
			} else if slices.Contains(NotDefault, eco) {
				why = fmt.Sprintf("no vulnerability data for the ecosystem %s, which is not loaded by default: add %s to vulndb.ecosystems in chark-server.yml and run \"chark-server vulndb update\"", eco, eco)
			}
			s.Warn("vulndb", "", why+": its components were not checked")
			continue
		}
		stale(f, eco)
		if distros[eco] != nil {
			missing, err := m.uncovered(ctx, eco, byEcosystem[eco])
			if err != nil {
				return fmt.Errorf("vulnerability database: %w", err)
			}
			for _, r := range missing {
				what := strings.TrimSpace(eco + " " + r)
				info.Unchecked = append(info.Unchecked, what)
				s.Warn("vulndb", "", "no vulnerability data for "+what+": its packages were not checked")
			}
		}
		found, err := m.advisories(ctx, s, eco, eco, byEcosystem[eco])
		if err != nil {
			return fmt.Errorf("vulnerability database: %w", err)
		}
		hits = append(hits, found...)
		if extra, ok := loaded[community[eco]]; ok {
			stale(extra, extra.Name)
			if found, err = m.advisories(ctx, s, extra.Name, eco, byEcosystem[eco]); err != nil {
				return fmt.Errorf("vulnerability database: %w", err)
			}
			hits = append(hits, found...)
		}
	}
	slices.Sort(info.Unchecked)
	groups := group(hits)
	exploits, err := m.exploits(ctx, groups)
	if err != nil {
		return fmt.Errorf("vulnerability database: %w", err)
	}
	for _, g := range groups {
		s.Vulnerabilities = append(s.Vulnerabilities, merge(g, exploits))
	}
	return nil
}

// uncovered returns the releases of a distribution without data, and removes their packages.
func (m *Matcher) uncovered(ctx context.Context, feed string, pkgs map[string]*pkg) ([]string, error) {
	var keys []string
	for _, p := range pkgs {
		release, _, _ := strings.Cut(p.name, "/")
		if k := releaseKey(release); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	records, err := m.DB.Advisories(ctx, feed, keys)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range keys {
		if slices.ContainsFunc(records, func(r Record) bool { return r.Key == k }) {
			continue
		}
		out = append(out, strings.TrimSuffix(k, "/"))
		maps.DeleteFunc(pkgs, func(_ string, p *pkg) bool { return strings.HasPrefix(p.name, k) })
	}
	return out, nil
}

// packages returns, by ecosystem, the packages with a version among the components, and how
// many components are not known well enough: those that are used, and those only for development.
func packages(s *model.Scan) (out map[string]map[string]*pkg, unnamed, development int) {
	out = map[string]map[string]*pkg{}
	for _, c := range s.Components {
		if c.ID == s.Metadata.Target.Root || c.Ecosystem == "" || c.Type == model.TypeApplication && c.Version == "" {
			continue // the project itself
		}
		if c.Properties[model.PropInstalledBy] != "" {
			continue // checked as part of the package of the operating system
		}
		p, err := packageurl.FromString(c.PURL)
		if err != nil || p.Version == "" || p.Type == "maven" && p.Namespace == "" {
			if c.Scope == model.ScopeExcluded {
				development++
			} else {
				unnamed++
			}
			continue
		}
		if p.Type == "deb" || p.Type == "apk" || p.Type == "rpm" {
			feed, name, version, label := distroPackage(p)
			add(out, pkg{ecosystem: feed, name: name, version: version, label: label}, c.ID)
			continue
		}
		name := p.Name
		if p.Namespace != "" {
			sep := "/"
			if p.Type == "maven" {
				sep = ":"
			}
			name = p.Namespace + sep + name
		}
		add(out, pkg{ecosystem: p.Type, name: packageName(p.Type, name), version: p.Version, own: own(c)}, c.ID)
	}
	return out, unnamed, development
}

// anyCompared reports whether there is something besides the projects of the target: that one of
// these has no advisories says nothing of what it uses.
func anyCompared(byEcosystem map[string]map[string]*pkg) bool {
	for _, pkgs := range byEcosystem {
		for _, p := range pkgs {
			if !p.own {
				return true
			}
		}
	}
	return false
}

// add adds a component to the packages that it is.
func add(to map[string]map[string]*pkg, p pkg, component string) {
	if to[p.ecosystem] == nil {
		to[p.ecosystem] = map[string]*pkg{}
	}
	key := p.name + "@" + p.version
	if p.own {
		key += " own"
	}
	if to[p.ecosystem][key] == nil {
		to[p.ecosystem][key] = &p
	}
	to[p.ecosystem][key].components = append(to[p.ecosystem][key].components, component)
}

// advisories compares the packages with the records of a feed.
func (m *Matcher) advisories(ctx context.Context, s *model.Scan, feed, eco string, pkgs map[string]*pkg) ([]*hit, error) {
	byName := map[string][]*pkg{}
	for _, k := range slices.Sorted(maps.Keys(pkgs)) {
		byName[pkgs[k].name] = append(byName[pkgs[k].name], pkgs[k])
	}
	records, err := m.DB.Advisories(ctx, feed, slices.Sorted(maps.Keys(byName)))
	if err != nil {
		return nil, err
	}
	about := map[string][]*Advisory{}
	for _, r := range records {
		a := &Advisory{}
		if err := json.Unmarshal(r.Data, a); err != nil {
			return nil, err
		}
		about[r.Key] = append(about[r.Key], a)
	}
	var out []*hit
	for name, ps := range byName {
		for _, p := range ps {
			pending(s, p, about[name])
			var failed []string
			for _, a := range about[name] {
				if p.own && strings.HasPrefix(a.ID, "MAL-") {
					continue // a malicious package that has the same name
				}
				yes, fixed, err := a.affects(eco, p.version)
				if err != nil && !yes {
					failed = append(failed, fmt.Sprintf("%s (%v)", a.by(), err))
				}
				if yes && !(a.Unmapped && contradicted(a, about[name])) {
					out = append(out, &hit{Advisory: *a, pkg: p, fixed: fixed})
				}
			}
			if len(failed) > 0 {
				slices.Sort(failed)
				if n := len(failed); n > 3 {
					failed = append(failed[:3], fmt.Sprintf("%d more", n-3))
				}
				s.Warn("vulndb", "", fmt.Sprintf("%s %s: this version cannot be compared with those of %s", p.shown(), p.version, strings.Join(failed, ", ")))
			}
		}
	}
	return out, nil
}

// contradicted reports whether another source has the ranges that a could not express. Its
// own word counts then, whatever it says.
func contradicted(a *Advisory, all []*Advisory) bool {
	return slices.ContainsFunc(all, func(b *Advisory) bool {
		return b != a && !b.Unmapped && slices.ContainsFunc(a.names(), func(n string) bool { return slices.Contains(b.names(), n) })
	})
}

// by is the name of the advisory itself.
func (a *Advisory) by() string { return cmp.Or(a.By, a.ID) }

func (a *Advisory) names() []string { return append([]string{a.ID}, a.Aliases...) }

// group puts together the advisories about the same vulnerability: those linked by a name.
func group(hits []*hit) [][]*hit {
	parent := map[string]string{}
	var find func(string) string
	find = func(n string) string {
		p, ok := parent[n]
		if !ok || p == n {
			parent[n] = n
			return n
		}
		root := find(p)
		parent[n] = root
		return root
	}
	for _, h := range hits {
		for _, n := range h.Aliases {
			parent[find(n)] = find(h.ID)
		}
	}
	by := map[string][]*hit{}
	for _, h := range hits {
		root := find(h.ID)
		by[root] = append(by[root], h)
	}
	out := make([][]*hit, 0, len(by))
	for _, k := range slices.Sorted(maps.Keys(by)) {
		g := by[k]
		slices.SortFunc(g, func(a, b *hit) int {
			return cmp.Or(compareNames(a.ID, b.ID), strings.Compare(a.pkg.name, b.pkg.name), strings.Compare(a.pkg.version, b.pkg.version))
		})
		out = append(out, divide(g)...)
	}
	return out
}

// divide separates the CVEs of a group: an advisory can be about more than one, and each has
// its own severity, and can be exploited or not. What has no CVE stays with those that share a
// name with it.
func divide(g []*hit) [][]*hit {
	isCVE := func(n string) bool { return strings.HasPrefix(n, "CVE-") }
	var cves []string
	for _, n := range names(g) {
		if isCVE(n) {
			cves = append(cves, n)
		}
	}
	if len(cves) < 2 {
		return [][]*hit{g}
	}
	var out [][]*hit
	placed := map[*hit]bool{}
	for _, cve := range cves {
		var part []*hit
		known := map[string]bool{}
		for _, h := range g {
			if ns := h.names(); slices.Contains(ns, cve) {
				one := *h
				one.ID, one.By = h.ID, h.by()
				if isCVE(h.ID) {
					one.ID = cve
				}
				one.Aliases = slices.DeleteFunc(slices.Clone(ns), func(n string) bool { return n == one.ID || isCVE(n) && n != cve })
				part = append(part, &one)
				placed[h] = true
				for _, n := range one.names() {
					known[n] = !isCVE(n)
				}
			}
		}
		for _, h := range g {
			if ns := h.names(); !slices.ContainsFunc(ns, isCVE) && slices.ContainsFunc(ns, func(n string) bool { return known[n] }) {
				part = append(part, h)
				placed[h] = true
			}
		}
		out = append(out, part)
	}
	for _, h := range g { // linked only by another without a CVE
		if !placed[h] {
			out[0] = append(out[0], h)
		}
	}
	return out
}

// compareNames puts the CVE first, then the names given by GitHub.
func compareNames(a, b string) int {
	rank := func(n string) int {
		if i := slices.IndexFunc([]string{"CVE-", "GHSA-", "GO-", "PYSEC-"}, func(p string) bool { return strings.HasPrefix(n, p) }); i >= 0 {
			return i
		}
		return 9
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
}

func names(g []*hit) []string {
	var out []string
	for _, h := range g {
		out = append(out, h.names()...)
	}
	slices.SortFunc(out, compareNames)
	return slices.Compact(out)
}

func (m *Matcher) exploits(ctx context.Context, groups [][]*hit) (map[string]Exploit, error) {
	var cves []string
	for _, g := range groups {
		for _, n := range names(g) {
			if strings.HasPrefix(n, "CVE-") {
				cves = append(cves, n)
			}
		}
	}
	found, err := m.DB.Exploits(ctx, cves)
	out := map[string]Exploit{}
	for _, e := range found {
		out[e.CVE] = e
	}
	return out, err
}

func merge(g []*hit, exploits map[string]Exploit) *model.Vulnerability {
	ns := names(g)
	v := &model.Vulnerability{ID: ns[0], Aliases: ns[1:], Severity: model.SeverityUnknown}
	if i := slices.IndexFunc(g, func(h *hit) bool { return h.URL == "" }); i >= 0 {
		v.URL = "https://osv.dev/vulnerability/" + g[i].by()
	} else {
		v.URL = g[0].URL
	}
	if slices.Contains(nativeEcosystems, g[0].pkg.ecosystem) {
		v.URL = "https://nvd.nist.gov/vuln/detail/" + g[0].ID
	}
	affected := map[string]*model.Affected{}
	for _, h := range g { // sorted: the first with a value wins
		if v.Summary == "" {
			v.Summary = h.Summary
		}
		if s := h.severity(); slices.Index(model.Severities, s) < slices.Index(model.Severities, v.Severity) {
			v.Severity = s
		}
		for _, c := range h.CVSS {
			if !slices.Contains(v.CVSS, c) {
				v.CVSS = append(v.CVSS, c)
			}
		}
		for _, c := range h.CWEs {
			if !slices.Contains(v.CWEs, c) {
				v.CWEs = append(v.CWEs, c)
			}
		}
		if h.Published != nil && (v.Published == nil || h.Published.Before(*v.Published)) {
			v.Published = h.Published
		}
		if h.Modified != nil && (v.Modified == nil || h.Modified.After(*v.Modified)) {
			v.Modified = h.Modified
		}
		for _, id := range h.pkg.components {
			a := affected[id]
			if a == nil {
				a = &model.Affected{Component: id}
				affected[id] = a
			}
			if !slices.Contains(a.Advisories, h.by()) {
				a.Advisories = append(a.Advisories, h.by())
			}
			for _, i := range h.Imports {
				if !slices.ContainsFunc(a.Imports, func(o model.VulnImport) bool { return reflect.DeepEqual(i, o) }) {
					a.Imports = append(a.Imports, i)
				}
			}
			for _, f := range h.fixed {
				if !slices.ContainsFunc(a.Fixed, func(o string) bool {
					c, err := versions.Compare(h.pkg.ecosystem, o, f)
					return o == f || err == nil && c == 0
				}) {
					a.Fixed = append(a.Fixed, f)
				}
			}
			slices.SortFunc(a.Fixed, func(x, y string) int { c, _ := versions.Compare(h.pkg.ecosystem, x, y); return c })
		}
	}
	for _, id := range slices.Sorted(maps.Keys(affected)) {
		v.Affects = append(v.Affects, *affected[id])
	}
	for _, n := range ns {
		e := exploits[n]
		if e.KEV != nil && v.Exploited == nil {
			v.Exploited = e.KEV
		}
		if e.Score != nil && (v.EPSS == nil || e.Score.Score > v.EPSS.Score) {
			v.EPSS = e.Score
		}
		for _, id := range e.EUVD {
			if !slices.Contains(v.Aliases, id) {
				v.Aliases = append(v.Aliases, id)
			}
		}
	}
	complete(v, ns, exploits)
	return v
}

// complete takes from the NVD what no advisory says. It does not change what they do say: they
// know the package, the NVD only the CVE.
func complete(v *model.Vulnerability, names []string, exploits map[string]Exploit) {
	noCVSS, noCWEs, noSeverity := len(v.CVSS) == 0, len(v.CWEs) == 0, v.Severity == model.SeverityUnknown
	for _, n := range names {
		r := exploits[n].NVD
		if r == nil {
			continue
		}
		if s := (&Advisory{CVSS: r.CVSS}).severity(); noSeverity && slices.Index(model.Severities, s) < slices.Index(model.Severities, v.Severity) {
			v.Severity, v.SeveritySource = s, NVD
		}
		for _, c := range r.CVSS {
			c.Source = NVD
			if noCVSS && !slices.Contains(v.CVSS, c) {
				v.CVSS = append(v.CVSS, c)
			}
		}
		for _, c := range r.CWEs {
			if noCWEs && !slices.Contains(v.CWEs, c) {
				v.CWEs = append(v.CWEs, c)
			}
		}
	}
	slices.Sort(v.CWEs)
	slices.SortFunc(v.CVSS, compareCVSS)
}

func compareCVSS(a, b model.CVSS) int {
	return cmp.Or(strings.Compare(b.Version, a.Version), cmp.Compare(b.Score, a.Score), strings.Compare(a.Vector, b.Vector))
}
