// Package simulate says what would change in a scan if some components had another version: the
// vulnerabilities that go away and those that come, and the steps of the post-quantum plan that
// become possible. It can also look for the versions. It works on the graph of a result: what the
// new versions bring with them, and whether the code works with them, is not known.
package simulate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// What to suggest upgrades for.
const (
	ForVulnerabilities = "vulnerabilities"
	ForPQC             = "pqc"
)

// States of the steps.
const (
	Ready      = "ready"
	Enabled    = "enabled"
	Upgradable = "upgradable"
	Blocked    = "blocked"
)

// ErrRequest is about what was asked for: its text is for the user.
var ErrRequest = errors.New("invalid upgrade")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRequest}, args...)...)
}

// Matcher looks for the vulnerabilities of the components of a scan.
type Matcher func(ctx context.Context, s *model.Scan) error

// group is a component at a version, wherever it is.
type group struct {
	ecosystem, name, version string
	components               []*model.Component
	why                      string // it cannot have another version alone, "" if it can
}

func (g *group) label() string { return strings.TrimSpace(g.name + " " + g.version) }

func (g *group) has(id string) bool {
	return slices.ContainsFunc(g.components, func(c *model.Component) bool { return c.ID == id })
}

// Upgrade is a change to make.
type Upgrade struct {
	group     *group
	to        string
	Suggested bool
}

// Plan is what to simulate.
type Plan struct {
	Upgrades []Upgrade
	Left     []api.SimulationLeft
	Notes    []string
}

func fullName(c *model.Component) string {
	if c.Group != "" {
		return c.Group + ":" + c.Name
	}
	return c.Name
}

const embedded = "chark:embedded"

// groups returns the components by name and version, in a constant order.
func groups(s *model.Scan) []*group {
	parents := map[string]string{}
	for _, r := range s.Relationships {
		if c := s.Component(r.From); r.Type == model.RelContains && c != nil && r.From != s.Metadata.Target.Root {
			parents[r.To] = strings.TrimSpace(fullName(c) + " " + c.Version)
		}
	}
	by := map[[4]string]*group{}
	for _, c := range s.Components {
		if c.ID == s.Metadata.Target.Root || c.Ecosystem == "" || c.Version == "" || c.Properties[model.PropInstalledBy] != "" ||
			c.Type == model.TypeApplication && c.Identified.Method == model.IDManifest {
			continue
		}
		why := ""
		switch {
		case c.OfSystem():
			why = "a package of the operating system: update the system, or the base image"
		case c.Properties[embedded] != "" && parents[c.ID] != "":
			why = "a copy inside " + parents[c.ID] + ": it changes with that one"
		case c.Properties[embedded] != "":
			why = "a copy inside another file: it changes with that one"
		}
		k := [4]string{c.Ecosystem, fullName(c), c.Version, why}
		g := by[k]
		if g == nil {
			g = &group{ecosystem: c.Ecosystem, name: fullName(c), version: c.Version, why: why}
			by[k] = g
		}
		g.components = append(g.components, c)
	}
	return slices.SortedFunc(maps.Values(by), func(a, b *group) int {
		return cmp.Or(strings.Compare(a.ecosystem, b.ecosystem), strings.Compare(a.name, b.name), strings.Compare(a.version, b.version), strings.Compare(a.why, b.why))
	})
}

// Make reads a request about a scan, whose vulnerabilities and readiness are those of today, and
// looks for the versions to suggest. Match can be nil: then there are no vulnerabilities.
func Make(ctx context.Context, s *model.Scan, req api.SimulationRequest, match Matcher) (*Plan, error) {
	all, p := groups(s), &Plan{}
	for _, u := range req.Upgrades {
		if err := p.add(all, u); err != nil {
			return nil, err
		}
	}
	if len(req.Suggest) == 0 {
		return p, nil
	}
	return p, p.suggest(ctx, s, all, req, match)
}

func (p *Plan) chosen(g *group) bool {
	return slices.ContainsFunc(p.Upgrades, func(u Upgrade) bool { return u.group == g })
}

// add finds the components that an upgrade is about.
func (p *Plan) add(all []*group, u api.Upgrade) error {
	if u.Component == "" || u.Version == "" {
		return refuse("a component and a version are needed")
	}
	var found []*group
	for _, g := range all {
		short := g.name[strings.LastIndex(g.name, ":")+1:]
		if (u.Ecosystem == "" || g.ecosystem == u.Ecosystem) && (strings.EqualFold(g.name, u.Component) || strings.EqualFold(short, u.Component)) && (u.From == "" || g.version == u.From) {
			found = append(found, g)
		}
	}
	if len(found) == 0 {
		return refuse("no component %q with a known version is in this scan", strings.TrimSpace(u.Component+" "+u.From))
	}
	for _, g := range found[1:] {
		if g.ecosystem != found[0].ecosystem || g.name != found[0].name {
			return refuse("%s is both %s (%s) and %s (%s): write its whole name and the ecosystem", u.Component, found[0].name, found[0].ecosystem, g.name, g.ecosystem)
		}
	}
	added, why := false, ""
	for _, g := range found {
		if g.why != "" {
			why = "is " + g.why
			continue
		}
		n, err := versions.Compare(g.ecosystem, u.Version, g.version)
		switch {
		case err != nil:
			return refuse("%s: %v", g.name, err)
		case n <= 0:
			why = "is already at " + g.version
			continue
		case p.chosen(g):
			return refuse("%s is there twice", g.label())
		}
		p.Upgrades = append(p.Upgrades, Upgrade{group: g, to: as(g, u.Version)})
		added = true
	}
	if !added {
		return refuse("%s %s", found[0].name, why)
	}
	return nil
}

// as writes a version in the way of the group: the advisories of Go have no "v".
func as(g *group, version string) string {
	if g.ecosystem == "golang" && strings.HasPrefix(g.version, "v") && !strings.HasPrefix(version, "v") {
		return "v" + version
	}
	return version
}

// apply gives the version to a copy of a component, which keeps its ID and so its place in the graph.
func apply(c *model.Component, version string) {
	c.Version = version
	if p, err := packageurl.FromString(c.PURL); err == nil {
		p.Version = version
		c.PURL = p.ToString()
	}
}

// Apply changes the versions in another copy of the scan.
func (p *Plan) Apply(s *model.Scan) {
	for _, u := range p.Upgrades {
		for _, c := range u.group.components {
			if x := s.Component(c.ID); x != nil {
				apply(x, u.to)
			}
		}
	}
}

// counts has the vulnerabilities to solve, by severity: fewer of the worst ones is better.
type counts [5]int

func rank(severity string) int {
	if i := slices.Index(model.Severities, severity); i >= 0 {
		return i
	}
	return len(model.Severities) - 1
}

// candidate is a version that could be suggested.
type candidate struct {
	version string
	checked bool
	left    counts
	vulns   []string // those left
}

// wanted is what a group needs.
type wanted struct {
	*group
	vulns      []string        // to solve
	before     counts          //
	accepted   map[string]bool // names of what is known not to matter here
	least      string          // the first version with what the plan needs
	candidates []*candidate
}

// rounds of the search: a version that solves a vulnerability can have others, solved by a later one.
const rounds = 4

// most versions of a component that are compared.
const mostCandidates = 40

func (p *Plan) suggest(ctx context.Context, s *model.Scan, all []*group, req api.SimulationRequest, match Matcher) error {
	least := len(model.Severities) - 1
	if req.Severity != "" {
		least = rank(req.Severity)
	}
	var search []*wanted
	system := 0
	for _, g := range all {
		if p.chosen(g) || !slices.ContainsFunc(g.components, func(c *model.Component) bool { return c.Scope != model.ScopeExcluded }) {
			continue
		}
		w := &wanted{group: g, accepted: map[string]bool{}}
		fixed := w.read(s, least)
		if !slices.Contains(req.Suggest, ForVulnerabilities) {
			fixed, w.vulns, w.before = nil, nil, counts{}
		}
		if slices.Contains(req.Suggest, ForPQC) && g.why == "" {
			w.least = needed(s, g)
		}
		switch {
		case len(w.vulns) == 0 && w.least == "":
			continue
		case g.why != "" && g.components[0].OfSystem():
			system++
			continue
		case g.why != "":
			p.leave(w, g.why)
			continue
		}
		w.propose(append(fixed, w.least)...)
		search = append(search, w)
	}
	if system > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%d packages of the operating system have vulnerabilities, and are not simulated: update the system, or the base image", system))
	}
	if err := check(ctx, s, search, least, match); err != nil {
		return err
	}
	for _, w := range search {
		c := w.best()
		if c == nil {
			p.leave(w, "no version that solves them is known")
			continue
		}
		p.Upgrades = append(p.Upgrades, Upgrade{group: w.group, to: c.version, Suggested: true})
		if len(c.vulns) > 0 {
			w.vulns = c.vulns
			p.leave(w, "no known version solves everything: "+c.version+" has these")
		}
	}
	return nil
}

func (p *Plan) leave(w *wanted, why string) {
	if len(w.vulns) > 0 {
		p.Left = append(p.Left, api.SimulationLeft{Ecosystem: w.ecosystem, Component: w.name, Version: w.version, Vulnerabilities: w.vulns, Reason: why})
	}
}

// read finds the vulnerabilities of the group to solve, and returns the versions that solve one.
func (w *wanted) read(s *model.Scan, least int) (fixed []string) {
	for _, v := range s.Vulnerabilities {
		affected, matters := false, false
		for _, a := range v.Affects {
			if !w.has(a.Component) {
				continue
			}
			affected = true
			if !a.Dismissed() {
				matters = true
				fixed = append(fixed, a.Fixed...)
			}
		}
		switch {
		case !affected:
		case !matters:
			for _, n := range append([]string{v.ID}, v.Aliases...) {
				w.accepted[n] = true
			}
		case rank(v.Severity) <= least:
			w.vulns = append(w.vulns, v.ID)
			w.before[rank(v.Severity)]++
		}
	}
	return fixed
}

// needed returns the lowest version of a group that makes a step of the plan possible, if nothing
// else does. The libraries that the code calls come before the others.
func needed(s *model.Scan, g *group) string {
	out := ""
	if s.PQC == nil {
		return out
	}
	for _, st := range s.PQC.Plan {
		if !depends(st) || len(st.Ready) > 0 {
			continue
		}
		called := slices.ContainsFunc(st.Upgrades, func(u model.PQCStepUpgrade) bool { return slices.Contains(st.Libraries, u.Component) })
		first := ""
		for _, u := range st.Upgrades {
			if !g.has(u.Component) || called && !slices.Contains(st.Libraries, u.Component) {
				continue
			}
			if n, err := versions.Compare(g.ecosystem, u.Version, first); first == "" || err == nil && n < 0 {
				first = u.Version
			}
		}
		if first == "" {
			continue
		}
		if n, err := versions.Compare(g.ecosystem, first, out); out == "" || err == nil && n > 0 { // every step
			out = first
		}
	}
	return out
}

// depends reports whether a step waits for a library: what is used, and that a quantum computer breaks.
func depends(st model.PQCStep) bool {
	return !st.Linked && !st.Classical && !st.Harmless && st.Kind != "protocol"
}

// propose adds the versions that are later than the one there is, and not earlier than what the plan needs.
func (w *wanted) propose(vs ...string) {
	for _, v := range vs {
		if v == "" || len(w.candidates) >= mostCandidates {
			continue
		}
		v = as(w.group, v)
		if n, err := versions.Compare(w.ecosystem, v, w.version); err != nil || n <= 0 {
			continue
		}
		if w.least != "" {
			if n, err := versions.Compare(w.ecosystem, v, w.least); err != nil || n < 0 {
				continue
			}
		}
		if !slices.ContainsFunc(w.candidates, func(c *candidate) bool { return c.version == v }) {
			w.candidates = append(w.candidates, &candidate{version: v})
		}
	}
}

func (w *wanted) solved() bool {
	return slices.ContainsFunc(w.candidates, func(c *candidate) bool { return c.checked && c.left == counts{} && !preview.MatchString(c.version) })
}

// check looks for the vulnerabilities of the candidates, all together: one more scan, made only of them.
func check(ctx context.Context, s *model.Scan, search []*wanted, least int, match Matcher) error {
	if match == nil {
		return nil
	}
	for range rounds {
		type owner struct {
			*wanted
			*candidate
		}
		probe, owners := model.New(), map[string]owner{}
		probe.Metadata.Target = s.Metadata.Target
		for _, w := range search {
			if w.solved() {
				continue
			}
			for _, c := range w.candidates {
				if c.checked {
					continue
				}
				x := *w.components[0]
				x.ID, c.checked = fmt.Sprintf("candidate-%d", len(owners)), true
				apply(&x, c.version)
				owners[x.ID] = owner{w, c}
				probe.Components = append(probe.Components, &x)
			}
		}
		if len(owners) == 0 {
			return nil
		}
		if err := match(ctx, probe); err != nil {
			return err
		}
		for _, v := range probe.Vulnerabilities {
			for _, a := range v.Affects {
				o, ok := owners[a.Component]
				if !ok || slices.ContainsFunc(append([]string{v.ID}, v.Aliases...), func(n string) bool { return o.accepted[n] }) {
					continue
				}
				if rank(v.Severity) <= least {
					o.left[rank(v.Severity)]++
					o.candidate.vulns = append(o.candidate.vulns, v.ID)
					o.propose(a.Fixed...)
				}
			}
		}
	}
	return nil
}

// preview are the versions that are not for everybody.
var preview = regexp.MustCompile(`(?i)([-.]|\d)(alpha|beta|rc|cr|preview|pre|snapshot|dev|m\d)|\d[ab]\d`)

// best returns the lowest version that solves everything, or the one that leaves less; nil if
// none is better than what there is.
func (w *wanted) best() *candidate {
	var out *candidate
	for _, c := range w.candidates {
		if out == nil || w.better(c, out) {
			out = c
		}
	}
	if out == nil || w.least == "" && slices.Compare(out.left[:], w.before[:]) >= 0 {
		return nil
	}
	return out
}

func (w *wanted) better(a, b *candidate) bool {
	early := func(c *candidate) int {
		if preview.MatchString(c.version) {
			return 1
		}
		return 0
	}
	order, _ := versions.Compare(w.ecosystem, a.version, b.version)
	return cmp.Or(slices.Compare(a.left[:], b.left[:]), early(a)-early(b), order) < 0
}
