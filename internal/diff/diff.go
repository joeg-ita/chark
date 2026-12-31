// Package diff compares two scans: what changed in the components, in their vulnerabilities
// and in the cryptography they use.
package diff

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// What a comparison may lack, besides the names of ecosystems.
const (
	NoVulnerabilities = "vulnerabilities"
	NoKEV             = "kev"
	NoCryptography    = "cryptography"
	// UncheckedComponents is set if there are more of them than before.
	UncheckedComponents = "unchecked components"
)

// component is what has the same name in a scan, whatever its version and place.
type component struct {
	ecosystem, name string
	versions        []string
	development     bool // every copy is
}

// side is a scan with its components by key.
type side struct {
	scan *model.Scan
	keys map[string]string // component ID → key
	by   map[string]*component
}

// rootKey is the key of the target itself, whose name can contain a version.
const rootKey = ""

func read(s *model.Scan) *side {
	out := &side{scan: s, keys: map[string]string{}, by: map[string]*component{}}
	for _, c := range s.Components {
		if c.ID == s.Metadata.Target.Root {
			out.keys[c.ID] = rootKey
			continue
		}
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + name
		}
		key := c.Ecosystem + "|" + name
		out.keys[c.ID] = key
		x := out.by[key]
		if x == nil {
			x = &component{ecosystem: c.Ecosystem, name: name, development: true}
			out.by[key] = x
		}
		x.development = x.development && c.Scope == model.ScopeExcluded
		if !slices.Contains(x.versions, c.Version) {
			x.versions = append(x.versions, c.Version)
			slices.Sort(x.versions)
		}
	}
	return out
}

// Compare says what changed from a scan to another.
func Compare(from, to *model.Scan) *api.ScanDiff {
	a, b := read(from), read(to)
	out := &api.ScanDiff{Components: []api.ComponentChange{}, Vulnerabilities: []api.VulnerabilityChange{}, Cryptography: []api.CryptoChange{}}
	out.Unchecked, out.Notes = missing(from, to)
	out.Components = append(out.Components, components(a, b)...)
	if !slices.Contains(out.Unchecked, NoVulnerabilities) {
		out.Vulnerabilities = append(out.Vulnerabilities, vulnerabilities(a, b, out.Unchecked)...)
	}
	out.Cryptography = append(out.Cryptography, cryptography(a, b)...)
	return out
}

// missing says what makes the two scans different besides their content.
func missing(from, to *model.Scan) (unchecked, notes []string) {
	x, y := from.Metadata.VulnDB, to.Metadata.VulnDB
	if x == nil || y == nil {
		unchecked = append(unchecked, NoVulnerabilities)
		notes = append(notes, "the vulnerabilities are not compared: a scan did not look for them")
	} else {
		unchecked = slices.Concat(x.Unchecked, y.Unchecked)
		slices.Sort(unchecked)
		unchecked = slices.Compact(unchecked)
		if len(unchecked) > 0 {
			notes = append(notes, "a scan had no vulnerability data for: "+strings.Join(unchecked, ", "))
		}
		if n := y.UncheckedComponents - x.UncheckedComponents; n > 0 {
			unchecked = append(unchecked, UncheckedComponents)
			notes = append(notes, fmt.Sprintf("%d components more than before were not checked for vulnerabilities, because their exact name or version is not known", n))
		}
	}
	if from.PQC == nil || to.PQC == nil {
		unchecked = append(unchecked, NoCryptography)
		notes = append(notes, "what is weak in the cryptography is not known: the plugin pqc is disabled")
	}
	kinds := func(s *model.Scan) map[string][]string {
		out := map[string][]string{}
		for _, p := range s.Metadata.Plugins {
			out[p.Name] = p.Kinds
		}
		return out
	}
	p, q := kinds(from), kinds(to)
	for _, n := range slices.Sorted(maps.Keys(maps.Collect(union(p, q)))) {
		_, before := p[n]
		_, after := q[n]
		what := slices.Concat(p[n], q[n])
		finds := slices.Contains(what, plugin.KindCataloger) || slices.Contains(what, plugin.KindCryptoDetector)
		if before == after || !finds {
			continue
		}
		notes = append(notes, "only one of the scans used the plugin "+n+": what it finds looks added or removed")
		if slices.Contains(what, plugin.KindCryptoDetector) && !slices.Contains(unchecked, NoCryptography) {
			unchecked = append(unchecked, NoCryptography)
		}
	}
	return unchecked, notes
}

// union goes through the keys of both maps.
func union[V any](a, b map[string]V) func(func(string, V) bool) {
	return func(yield func(string, V) bool) {
		for _, m := range []map[string]V{a, b} {
			for k, v := range m {
				if !yield(k, v) {
					return
				}
			}
		}
	}
}

func components(a, b *side) []api.ComponentChange {
	var out []api.ComponentChange
	for _, k := range slices.Sorted(maps.Keys(maps.Collect(union(a.by, b.by)))) {
		x, y := a.by[k], b.by[k]
		any := cmp.Or(y, x)
		c := api.ComponentChange{Change: "changed", Ecosystem: any.ecosystem, Name: any.name, Development: any.development, From: []string{}, To: []string{}}
		switch {
		case x == nil:
			c.Change, c.To = "added", y.versions
		case y == nil:
			c.Change, c.From = "removed", x.versions
		case slices.Equal(x.versions, y.versions):
			continue
		default:
			c.From, c.To = x.versions, y.versions
		}
		out = append(out, c)
	}
	return out
}

// affected is a version of a component with a vulnerability.
type affected struct {
	vuln         *model.Vulnerability
	key, version string
	fixed        []string
	development  bool
}

// found lists what is affected in a scan, without the ecosystems to ignore.
func (s *side) found(ignore []string) []affected {
	var out []affected
	for _, v := range s.scan.Vulnerabilities {
		seen := map[string]int{}
		for _, a := range v.Affects {
			c := s.scan.Component(a.Component)
			if c == nil || a.Dismissed() || slices.Contains(ignore, c.Ecosystem) {
				continue
			}
			key, dev := s.keys[c.ID], c.Scope == model.ScopeExcluded
			if i, ok := seen[key+"@"+c.Version]; ok {
				out[i].development = out[i].development && dev
				continue
			}
			seen[key+"@"+c.Version] = len(out)
			out = append(out, affected{v, key, c.Version, a.Fixed, dev})
		}
	}
	return out
}

// index has the vulnerabilities by each of their names and by component.
func index(all []affected) map[string]*model.Vulnerability {
	out := map[string]*model.Vulnerability{}
	for _, x := range all {
		for _, n := range append([]string{x.vuln.ID}, x.vuln.Aliases...) {
			out[n+"|"+x.key] = x.vuln
		}
	}
	return out
}

// same finds the vulnerability in the other scan, where it may have another name.
func same(in map[string]*model.Vulnerability, x affected) *model.Vulnerability {
	for _, n := range append([]string{x.vuln.ID}, x.vuln.Aliases...) {
		if v := in[n+"|"+x.key]; v != nil {
			return v
		}
	}
	return nil
}

func rank(severity string) int { return slices.Index(model.Severities, severity) }

// News lists what got worse from a scan to another of the same target, for who is told about it:
// the vulnerabilities that are new, now known to be exploited, or more severe than before. The
// development dependencies are left out.
func News(from, to *model.Scan) []api.WebhookVulnerability {
	ignore, _ := missing(from, to)
	if slices.Contains(ignore, NoVulnerabilities) {
		return nil
	}
	a, b := read(from), read(to)
	var out []api.WebhookVulnerability
	for _, c := range vulnerabilities(a, b, ignore) {
		if c.Change != "resolved" && !c.Development {
			out = append(out, api.WebhookVulnerability{Change: c.Change, ID: c.ID, Severity: c.Severity, Exploited: c.Exploited,
				Component: c.Component, Version: c.Version, Fixed: c.Fixed, Cause: c.Cause})
		}
	}
	was := index(a.found(ignore))
	for _, x := range b.found(ignore) {
		old := same(was, x)
		if old == nil || x.development || rank(x.vuln.Severity) >= rank(old.Severity) || old.Exploited == nil && x.vuln.Exploited != nil && !slices.Contains(ignore, NoKEV) {
			continue
		}
		v := api.WebhookVulnerability{Change: "severity", ID: x.vuln.ID, Severity: x.vuln.Severity, PreviousSeverity: old.Severity,
			Exploited: x.vuln.Exploited != nil, Version: x.version, Fixed: x.fixed, Cause: "data"}
		if c := b.by[x.key]; c != nil {
			v.Component = c.name
		}
		out = append(out, v)
	}
	return out
}

func vulnerabilities(a, b *side, ignore []string) []api.VulnerabilityChange {
	before, after := a.found(ignore), b.found(ignore)
	var out []api.VulnerabilityChange
	add := func(change string, x affected, other *side) {
		c := api.VulnerabilityChange{Change: change, ID: x.vuln.ID, Severity: x.vuln.Severity, Exploited: x.vuln.Exploited != nil,
			Version: x.version, Fixed: x.fixed, Development: x.development, Cause: "components"}
		if o := cmp.Or(a.by[x.key], b.by[x.key]); o != nil {
			c.Component = o.name
		}
		// The same version was there and was not known to be affected, or is no more.
		if o := other.by[x.key]; o != nil && slices.Contains(o.versions, x.version) {
			c.Cause = "data"
		}
		out = append(out, c)
	}
	was, is := index(before), index(after)
	for _, x := range after {
		switch old := same(was, x); {
		case old == nil:
			add("new", x, a)
		case old.Exploited == nil && x.vuln.Exploited != nil && !slices.Contains(ignore, NoKEV):
			add("exploited", x, a)
			out[len(out)-1].Cause = "data"
		}
	}
	for _, x := range before {
		if same(is, x) == nil {
			add("resolved", x, b)
		}
	}
	order := []string{"new", "exploited", "resolved"}
	slices.SortStableFunc(out, func(x, y api.VulnerabilityChange) int {
		return cmp.Or(cmp.Compare(slices.Index(order, x.Change), slices.Index(order, y.Change)),
			cmp.Compare(slices.Index(model.Severities, x.Severity), slices.Index(model.Severities, y.Severity)),
			strings.Compare(x.ID, y.ID), strings.Compare(x.Component, y.Component), strings.Compare(x.Version, y.Version))
	})
	return out
}

// use is an asset used by a component. A certificate renewed with the same algorithms is the
// same: the quantum class is part of what tells an asset from another.
type use struct{ assetType, name, quantum, key string }

// quiet is a use that is not to worry about: of code that is only linked in a binary, or that
// the project declares to protect nothing.
type quiet struct{ linked, harmless bool }

func (q quiet) yes() bool { return q.linked || q.harmless }

func (s *side) uses() map[use]quiet {
	type class struct {
		quantum string
		quiet
	}
	classes := map[string]class{}
	if s.scan.PQC != nil {
		for _, a := range s.scan.PQC.Assets {
			classes[a.Asset] = class{a.Quantum, quiet{a.Linked, a.Harmless}}
		}
	}
	out := map[use]quiet{}
	for _, r := range s.scan.Relationships {
		key, ok := s.keys[r.From]
		a := s.scan.Asset(r.To)
		if r.Type != model.RelUses || !ok || a == nil {
			continue
		}
		c := classes[a.ID]
		u := use{a.AssetType, a.Name, c.quantum, key}
		old, seen := out[u]
		out[u] = quiet{c.linked && (old.linked || !seen), c.harmless && (old.harmless || !seen)}
	}
	return out
}

func cryptography(a, b *side) []api.CryptoChange {
	was, is := a.uses(), b.uses()
	var out []api.CryptoChange
	add := func(change string, u use, q quiet) {
		c := api.CryptoChange{Change: change, Asset: u.name, Type: u.assetType, Quantum: u.quantum, Linked: q.linked, Harmless: q.harmless, Target: u.key == rootKey}
		if o := cmp.Or(b.by[u.key], a.by[u.key]); o != nil {
			c.Component = o.name
		}
		c.Regression = change == "added" && !q.yes() && (u.quantum == model.QuantumWeak || u.quantum == model.QuantumVulnerable)
		out = append(out, c)
	}
	for u, q := range is {
		if old, ok := was[u]; !ok || old.yes() && !q.yes() {
			add("added", u, q)
		}
	}
	for u, q := range was {
		if _, ok := is[u]; !ok {
			add("removed", u, q)
		}
	}
	first := func(yes bool) int {
		if yes {
			return 0
		}
		return 1
	}
	slices.SortFunc(out, func(x, y api.CryptoChange) int {
		return cmp.Or(first(x.Regression)-first(y.Regression), strings.Compare(x.Change, y.Change), strings.Compare(x.Type, y.Type),
			strings.Compare(x.Asset, y.Asset), strings.Compare(x.Component, y.Component), strings.Compare(x.Quantum, y.Quantum))
	})
	return out
}
