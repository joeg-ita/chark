package pqc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/joeg-ita/chark/pkg/model"
)

// Format of the migration plan.
const Format = "pqc"

// Formats implements plugin.Reporter.
func (*Analyzer) Formats() []string { return []string{Format} }

// Write implements plugin.Reporter: the migration plan, for people.
func (*Analyzer) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	p := s.PQC
	if p == nil {
		return errors.New("the readiness was not assessed")
	}
	assets, comps := map[string]*model.CryptoAsset{}, map[string]*model.Component{}
	for _, a := range s.CryptoAssets {
		assets[a.ID] = a
	}
	for _, c := range s.Components {
		comps[c.ID] = c
	}
	b := &strings.Builder{}
	fmt.Fprintf(b, "Post-quantum readiness of %s on %s\n", printable(s.Metadata.Target.Name), p.AsOf)
	for _, x := range p.Profiles {
		fmt.Fprintf(b, "  %s: %s (%s)\n", x.ID, x.Title, cmp.Or(x.Edition, "no edition"))
	}
	fmt.Fprintf(b, "\n%s\n", Summary(p))
	title := ""
	for _, g := range Groups(s) {
		t := "MIGRATION PLAN"
		switch {
		case g.Linked:
			t = "LINKED IN BINARIES (the code is there; whether it runs is not known)"
		case g.Classical:
			t = "TO REPLACE REGARDLESS OF QUANTUM COMPUTERS"
		}
		if t != title {
			fmt.Fprintf(b, "\n%s\n", t)
			title = t
		}
		fmt.Fprintf(b, "\n%s: %s\n", strings.ReplaceAll(g.Kind, "-", " "), g.Action)
		for _, h := range g.How {
			fmt.Fprintf(b, "  - %s\n", printable(h))
		}
		tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
		for _, x := range g.Components {
			name := printable(x.Name)
			if x.Count > 1 {
				name += fmt.Sprintf(" (x%d)", x.Count)
			}
			fmt.Fprintf(tw, "    %s\t%s\t%s\n", name, When(x.Status, x.Deprecated, x.Deadline), printable(list(x.Assets, 8)))
		}
		_ = tw.Flush() // to memory
	}
	if len(p.Assets) > 0 {
		fmt.Fprintln(b)
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for i, x := range p.Assets {
		if i == 0 {
			fmt.Fprint(tw, "ASSET\tQUANTUM")
			for _, f := range p.Profiles {
				fmt.Fprint(tw, "\t", strings.ToUpper(f.ID))
			}
			fmt.Fprintln(tw, "\tNOTE")
		}
		a := assets[x.Asset]
		if a == nil {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s", printable(a.Name), x.Quantum)
		for _, f := range p.Profiles {
			fmt.Fprint(tw, "\t", verdict(&x, f.ID))
		}
		note := x.Note
		if x.Linked {
			note = strings.TrimPrefix(note+"; linked only", "; ")
		}
		fmt.Fprintf(tw, "\t%s\n", cmp.Or(note, "-"))
	}
	if len(p.Libraries) > 0 {
		fmt.Fprintln(tw, "\nLIBRARY\tVERSION\tPOST-QUANTUM NOW\tWITH AN UPGRADE")
		seen := map[string]bool{}
		for _, l := range p.Libraries {
			c := comps[l.Component]
			if c == nil || seen[label(c)] {
				continue
			}
			seen[label(c)] = true
			var up []string
			for _, u := range l.Upgrades {
				up = append(up, u.Version+": "+strings.Join(u.Algorithms, ", "))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(c.Name), cmp.Or(printable(c.Version), "-"), cmp.Or(strings.Join(l.Offers, ", "), "no"), cmp.Or(strings.Join(up, "; "), "-"))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Group is the work of one kind that is done in the same way in some components.
type Group struct {
	Kind, Action      string
	How               []string
	Linked, Classical bool
	Components        []GroupComponent
}

// GroupComponent is a component of a Group, or some copies of it.
type GroupComponent struct {
	Name                         string
	Count                        int
	Assets                       []string // names
	Status, Deprecated, Deadline string
}

// Groups gathers the steps of the plan to be read by people. The order is that of the plan.
func Groups(s *model.Scan) []*Group {
	names := map[string]string{}
	for _, a := range s.CryptoAssets {
		names[a.ID] = a.Name
	}
	for _, c := range s.Components {
		names[c.ID] = label(c)
	}
	var out []*Group
	index := map[string]*Group{}
	for _, st := range s.PQC.Plan {
		key := fmt.Sprint(st.Linked, st.Kind, st.Action, st.How)
		g := index[key]
		if g == nil {
			g = &Group{Kind: st.Kind, Action: st.Action, How: st.How, Linked: st.Linked, Classical: st.Classical}
			index[key] = g
			out = append(out, g)
		}
		c := GroupComponent{Name: names[st.Component], Count: 1, Status: st.Status, Deprecated: st.Deprecated, Deadline: st.Deadline}
		if st.Module != "" {
			c.Name += ", in " + printable(st.Module)
		}
		for _, id := range st.Assets {
			c.Assets = append(c.Assets, names[id])
		}
		slices.Sort(c.Assets)
		c.Assets = slices.Compact(c.Assets)
		if i := slices.IndexFunc(g.Components, func(o GroupComponent) bool { return o.Name == c.Name && slices.Equal(o.Assets, c.Assets) }); i >= 0 {
			g.Components[i].Count++
			continue
		}
		g.Components = append(g.Components, c)
	}
	return out
}

// Summary counts the assets by what a quantum computer means for them.
func Summary(p *model.PQC) string {
	count := map[string]int{}
	first, risk := "", ""
	for _, a := range p.Assets {
		if a.Linked {
			count["linked"]++
			continue
		}
		count[a.Quantum]++
		if a.Quantum == model.QuantumVulnerable && a.Deadline != "" && (first == "" || a.Deadline < first) {
			first = a.Deadline
		}
		if a.Quantum == model.QuantumVulnerable && a.Deprecated != "" && (risk == "" || a.Deprecated < risk) {
			risk = a.Deprecated
		}
	}
	out := fmt.Sprintf("%d crypto assets used: %d quantum-vulnerable, %d hybrid, %d resistant, %d weak already, %d unknown", len(p.Assets)-count["linked"],
		count[model.QuantumVulnerable], count[model.QuantumHybrid], count[model.QuantumResistant], count[model.QuantumWeak], count[model.QuantumUnknown])
	if n := count["linked"]; n > 0 {
		out += fmt.Sprintf("; %d more only linked in binaries", n)
	}
	if first != "" {
		out += "; first deadline " + first
		if risk != "" && risk < first {
			out += ", deprecated after " + risk
		}
	}
	return out
}

// When says how long something is allowed.
func When(status, deprecated, deadline string) string {
	switch {
	case status == model.PQCDisallowed || deadline == "":
		return cmp.Or(status, "-")
	case status == model.PQCDeprecated:
		return "deprecated, allowed until " + deadline
	case deprecated != "" && deprecated < deadline:
		return "deprecated after " + deprecated + ", ends " + deadline
	}
	return "allowed until " + deadline
}

func verdict(a *model.PQCAsset, profile string) string {
	for _, v := range a.Verdicts {
		if v.Profile != profile {
			continue
		}
		return When(v.Status, v.Deprecated, v.Deadline)
	}
	return "-"
}

func label(c *model.Component) string {
	name := c.Name
	if c.Group != "" {
		name = c.Group + ":" + name
	}
	return printable(strings.TrimSpace(name + " " + c.Version))
}

func list(names []string, most int) string {
	if n := len(names); n > most {
		return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", n-most)
	}
	return strings.Join(names, ", ")
}

// printable keeps the text that comes from the files on its line.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
