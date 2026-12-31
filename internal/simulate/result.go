package simulate

import (
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/diff"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Result compares a scan with its copy with the new versions. The vulnerabilities and the
// readiness of both are those of today.
func (p *Plan) Result(before, after *model.Scan) *api.Simulation {
	d := diff.Compare(before, after)
	out := &api.Simulation{Upgrades: []api.SimulatedUpgrade{}, Left: append([]api.SimulationLeft{}, p.Left...), Vulnerabilities: d.Vulnerabilities, PQC: []api.SimulatedStep{},
		Unchecked: d.Unchecked, Notes: append(d.Notes, p.Notes...)}
	ready := map[string]bool{}
	if before.PQC != nil {
		for _, st := range before.PQC.Plan {
			if depends(st) {
				ready[stepKey(st)] = len(st.Ready) > 0
			}
		}
	}
	enabled := map[string]int{} // by component
	if after.PQC != nil {
		for _, st := range after.PQC.Plan {
			if !depends(st) {
				continue
			}
			x := step(after, st, ready[stepKey(st)])
			if x.State == Enabled {
				for _, id := range st.Ready {
					enabled[id]++
				}
			}
			out.PQC = append(out.PQC, x)
		}
	}
	for _, u := range p.Upgrades {
		x := api.SimulatedUpgrade{Ecosystem: u.group.ecosystem, Component: u.group.name, From: u.group.version, To: u.to, Suggested: u.Suggested,
			Major: major(u.group.version) != major(u.to), Places: len(u.group.components)}
		was, is := active(before, u.group), active(after, u.group)
		x.Resolves, x.Introduces = missing(was, is), missing(is, was)
		for _, c := range u.group.components {
			x.Enables = max(x.Enables, enabled[c.ID])
		}
		out.Upgrades = append(out.Upgrades, x)
	}
	if len(p.Upgrades) > 0 {
		out.Notes = append(out.Notes, "what the new versions depend on, and whether the code works with them, is not simulated")
	}
	return out
}

func stepKey(st model.PQCStep) string { return st.Component + "|" + st.Module + "|" + st.Kind }

func step(s *model.Scan, st model.PQCStep, was bool) api.SimulatedStep {
	out := api.SimulatedStep{Module: st.Module, Kind: st.Kind, Assets: []string{}, State: Blocked}
	name := func(id string) string {
		c := s.Component(id)
		if c == nil {
			return ""
		}
		return strings.TrimSpace(fullName(c) + " " + c.Version)
	}
	if st.Component != s.Metadata.Target.Root {
		out.Component = name(st.Component)
	}
	for _, id := range st.Assets {
		if a := s.Asset(id); a != nil {
			out.Assets = append(out.Assets, a.Name)
		}
	}
	switch {
	case len(st.Ready) > 0 && was:
		out.State = Ready
	case len(st.Ready) > 0:
		out.State = Enabled
	case len(st.Upgrades) > 0:
		out.State = Upgradable
	}
	for _, id := range st.Ready {
		out.With = append(out.With, name(id))
	}
	if out.State == Upgradable {
		for _, u := range st.Upgrades {
			if c := s.Component(u.Component); c != nil {
				out.With = append(out.With, fullName(c)+" "+u.Version)
			}
		}
	}
	slices.Sort(out.Assets)
	slices.Sort(out.With)
	out.Assets, out.With = slices.Compact(out.Assets), slices.Compact(out.With)
	return out
}

// active returns the names of each vulnerability of a group that counts.
func active(s *model.Scan, g *group) (out [][]string) {
	for _, v := range s.Vulnerabilities {
		if slices.ContainsFunc(v.Affects, func(a model.Affected) bool { return g.has(a.Component) && !a.Dismissed() }) {
			out = append(out, append([]string{v.ID}, v.Aliases...))
		}
	}
	return out
}

// missing counts what is in a and not in b, where it can have another name.
func missing(a, b [][]string) (n int) {
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y []string) bool {
			return slices.ContainsFunc(x, func(name string) bool { return slices.Contains(y, name) })
		}) {
			n++
		}
	}
	return n
}

var numbers = regexp.MustCompile(`\d+`)

// major returns the part of a version that changes when the code that uses it may have to.
func major(version string) string {
	ns := numbers.FindAllString(version, 2)
	if len(ns) == 2 && ns[0] == "0" {
		return ns[0] + "." + ns[1]
	}
	if len(ns) == 0 {
		return version
	}
	return ns[0]
}
