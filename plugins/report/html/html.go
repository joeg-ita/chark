// Package html writes a report for people in a single HTML file, without scripts and without
// anything to load.
package html

import (
	"cmp"
	"context"
	_ "embed"
	"html/template"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	pqcplugin "github.com/joeg-ita/chark/plugins/analyze/pqc"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "html"

// Format handled.
const Format = "html"

// Factory creates the reporter.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return reporter{}, nil
}

type reporter struct{}

func (reporter) Name() string      { return Name }
func (reporter) Offline() bool     { return true }
func (reporter) Formats() []string { return []string{Format} }

//go:embed report.html
var page string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":     strings.Join,
	"when":     pqcplugin.When,
	"declared": pqcplugin.Declared,
	"state":    pqcplugin.State,
	"date":     func(t time.Time) string { return t.UTC().Format(time.DateOnly) },
	"words":    func(s string) string { return strings.ReplaceAll(s, "-", " ") },
}).Parse(page))

type asset struct {
	*model.CryptoAsset
	PQC      *model.PQCAsset
	Verdicts []*model.PQCVerdict // one for each profile, nil if it says nothing
	Users    []string
}

type vulnerability struct {
	*model.Vulnerability
	Score      float64
	Components []affected
}

type affected struct{ Name, Fixed, Status string }

type library struct {
	Name     string
	Offers   []string
	Upgrades []model.PQCUpgrade
}

type view struct {
	*model.Scan
	Summary                      string
	Used, Weak, Linked, Harmless []*pqcplugin.Group
	Assets                       []asset
	Offered                      int
	Libraries                    []library
	Vulns                        []vulnerability
	Dismissed                    int
	Severities                   []count
	Components                   []*model.Component
}

type count struct {
	Name string
	N    int
}

func (reporter) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	return tmpl.Execute(w, build(s))
}

func label(c *model.Component) string {
	name := c.Name
	if c.Group != "" {
		name = c.Group + ":" + name
	}
	return strings.TrimSpace(name + " " + c.Version)
}

func build(s *model.Scan) *view {
	v := &view{Scan: s}
	comps, users := map[string]string{}, map[string][]string{}
	for _, c := range s.Components {
		comps[c.ID] = label(c)
		if c.ID != s.Metadata.Target.Root {
			v.Components = append(v.Components, c)
		}
	}
	for _, r := range s.Relationships {
		if name := comps[r.From]; r.Type == model.RelUses && name != "" {
			users[r.To] = append(users[r.To], name)
		}
	}
	assessed := map[string]*model.PQCAsset{}
	if p := s.PQC; p != nil {
		v.Summary = pqcplugin.Summary(p)
		for i := range p.Assets {
			assessed[p.Assets[i].Asset] = &p.Assets[i]
		}
	}
	for _, a := range s.CryptoAssets {
		if len(a.Evidence) == 0 {
			v.Offered++
			continue
		}
		x := asset{CryptoAsset: a, PQC: assessed[a.ID], Users: slices.Compact(slices.Sorted(slices.Values(users[a.ID])))}
		if x.PQC != nil {
			for _, p := range s.PQC.Profiles {
				var found *model.PQCVerdict
				for i := range x.PQC.Verdicts {
					if x.PQC.Verdicts[i].Profile == p.ID {
						found = &x.PQC.Verdicts[i]
					}
				}
				x.Verdicts = append(x.Verdicts, found)
			}
		}
		v.Assets = append(v.Assets, x)
	}
	slices.SortStableFunc(v.Assets, func(a, b asset) int {
		x, y := cmp.Or(a.PQC, &model.PQCAsset{}), cmp.Or(b.PQC, &model.PQCAsset{})
		return model.ComparePQC(x.Status, x.Deadline, y.Status, y.Deadline)
	})
	if p := s.PQC; p != nil {
		for _, g := range pqcplugin.Groups(s) {
			switch {
			case g.Harmless:
				v.Harmless = append(v.Harmless, g)
			case g.Linked:
				v.Linked = append(v.Linked, g)
			case g.Classical:
				v.Weak = append(v.Weak, g)
			default:
				v.Used = append(v.Used, g)
			}
		}
		seen := map[string]bool{}
		for _, l := range p.Libraries {
			if name := comps[l.Component]; !seen[name] {
				seen[name] = true
				v.Libraries = append(v.Libraries, library{Name: name, Offers: l.Offers, Upgrades: l.Upgrades})
			}
		}
	}
	n := map[string]int{}
	for _, x := range s.Vulnerabilities {
		if x.Dismissed() {
			v.Dismissed++
		} else {
			n[x.Severity]++
		}
		y := vulnerability{Vulnerability: x}
		if len(x.CVSS) > 0 {
			y.Score = x.CVSS[0].Score
		}
		for _, a := range x.Affects {
			y.Components = append(y.Components, affected{comps[a.Component], strings.Join(a.Fixed, ", "), a.Describe()})
		}
		v.Vulns = append(v.Vulns, y)
	}
	for _, sev := range model.Severities {
		if n[sev] > 0 {
			v.Severities = append(v.Severities, count{sev, n[sev]})
		}
	}
	return v
}
