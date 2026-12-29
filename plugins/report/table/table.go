// Package table writes a human-readable summary of the scan.
package table

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "table"

// Format handled.
const Format = "table"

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

func (reporter) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVERSION\tTYPE\tECOSYSTEM\tSCOPE\tLOCATION")
	n := 0
	for _, c := range s.Components {
		if c.ID == s.Metadata.Target.Root {
			continue
		}
		n++
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + c.Name
		}
		loc := ""
		if len(c.Locations) > 0 {
			loc = c.Locations[0]
			if len(c.Locations) > 1 {
				loc += fmt.Sprintf(" (+%d)", len(c.Locations)-1)
			}
		}
		version := c.Version
		if version == "" {
			version = "-"
		}
		scope := c.Scope
		if c.Properties[model.PropTest] != "" {
			scope = "test"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, version, c.Type, dash(c.Ecosystem), dash(scope), loc)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if err := crypto(s, w); err != nil {
		return err
	}
	if err := vulnerabilities(s, w); err != nil {
		return err
	}
	st := s.Metadata.Stats
	fmt.Fprintf(w, "\n%d components in %s · %d files, %d archives, %d skipped · %.1fs\n",
		n, s.Metadata.Target.Name, st.Files, st.Archives, st.Skipped, s.Metadata.Duration)
	if k := len(s.Metadata.Warnings); k > 0 {
		fmt.Fprintf(w, "%d warnings:\n", k)
		for i, wr := range s.Metadata.Warnings {
			if i == 10 {
				fmt.Fprintf(w, "  … %d more (see chark-json)\n", k-10)
				break
			}
			msg, _, _ := strings.Cut(wr.Message, "\n")
			fmt.Fprintf(w, "  %s: %s\n", strings.TrimSpace(wr.Plugin+" "+wr.Location), msg)
		}
	}
	return nil
}

func vulnerabilities(s *model.Scan, w io.Writer) error {
	if s.Metadata.VulnDB == nil {
		return nil
	}
	db := s.Metadata.VulnDB
	if len(s.Vulnerabilities) == 0 {
		missing := ""
		if len(db.Unchecked) > 0 {
			missing = " (without data for: " + strings.Join(db.Unchecked, ", ") + ")"
		}
		text := "no known vulnerabilities" + missing
		switch {
		case db.NoneChecked && db.UncheckedComponents == 0:
			text = "vulnerabilities not checked: no component to compare was found"
		case db.NoneChecked:
			text = fmt.Sprintf("vulnerabilities not checked: the exact name or version of the %d components is not known", db.UncheckedComponents)
		case db.UncheckedComponents > 0:
			text = fmt.Sprintf("no known vulnerabilities in the components checked%s, but %d were not: their exact name or version is not known", missing, db.UncheckedComponents)
		}
		_, err := fmt.Fprintf(w, "\n%s\n", text)
		return err
	}
	comps := map[string]*model.Component{}
	for _, c := range s.Components {
		comps[c.ID] = c
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "VULNERABILITY\tSEVERITY\tCVSS\tEPSS\tEXPLOITED\tCOMPONENT\tVERSION\tFIXED IN\tSTATUS")
	count := map[string]int{}
	n, dismissed := 0, 0
	for _, v := range s.Vulnerabilities {
		if v.Dismissed() {
			dismissed++
		} else {
			n++
			count[v.Severity]++
		}
		score, epss, exploited := "-", "-", "-"
		if len(v.CVSS) > 0 {
			score = fmt.Sprintf("%.1f", v.CVSS[0].Score)
		}
		if v.EPSS != nil {
			epss = fmt.Sprintf("%.1f%%", 100*v.EPSS.Score)
		}
		if v.Exploited != nil {
			exploited = "yes"
		}
		for _, a := range v.Affects {
			c := comps[a.Component]
			if c == nil {
				continue
			}
			name := c.Name
			if c.Group != "" {
				name = c.Group + ":" + name
			}
			if c.Scope == model.ScopeExcluded {
				if c.Properties[model.PropTest] != "" {
					name += " (test)"
				} else {
					name += " (dev)"
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.Severity, score, epss, exploited, name, c.Version, dash(strings.Join(a.Fixed, ", ")), dash(a.Describe()))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	var parts []string
	for _, sev := range model.Severities {
		if n := count[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if dismissed > 0 {
		parts = append(parts, fmt.Sprintf("%d more that do not affect it", dismissed))
	}
	_, err := fmt.Fprintf(w, "\n%d vulnerabilities: %s\n", n, strings.Join(parts, ", "))
	if err == nil && db.UncheckedComponents > 0 {
		_, err = fmt.Fprintf(w, "%d components were not checked: their exact name or version is not known\n", db.UncheckedComponents)
	}
	return err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
