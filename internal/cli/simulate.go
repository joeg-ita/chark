package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/joeg-ita/chark/pkg/api"
)

type simulateCmd struct {
	cli       *CLI
	Suggest   []string `long:"suggest" choice:"vulnerabilities" choice:"pqc" description:"complete the upgrades given with those that solve the vulnerabilities, or that the post-quantum plan needs; repeatable. Without components, both"`
	Severity  string   `long:"severity" choice:"critical" choice:"high" choice:"medium" choice:"low" choice:"unknown" description:"suggest only for vulnerabilities at least this severe"`
	Ecosystem string   `long:"ecosystem" value-name:"NAME" description:"that of the components given, if more than one has the name"`
	Args      struct {
		Scan     string   `positional-arg-name:"scan-id" required:"yes"`
		Upgrades []string `positional-arg-name:"component@version" description:"e.g. cryptography@49.0.0 or org.example:lib@2.1; only from a version: lib@1.0=2.1"`
	} `positional-args:"yes"`
}

// upgrade reads component@version, or component@from=version. The name can begin with @.
func upgrade(s, ecosystem string) (api.Upgrade, error) {
	i := strings.LastIndex(s, "@")
	if i <= 0 || i == len(s)-1 {
		return api.Upgrade{}, fmt.Errorf("%q must be component@version", s)
	}
	u := api.Upgrade{Ecosystem: ecosystem, Component: s[:i], Version: s[i+1:]}
	if from, to, ok := strings.Cut(u.Version, "="); ok {
		if from == "" || to == "" {
			return api.Upgrade{}, fmt.Errorf("%q must be component@from=version", s)
		}
		u.From, u.Version = from, to
	}
	return u, nil
}

// Execute implements flags.Commander.
func (s *simulateCmd) Execute([]string) error {
	req := api.SimulationRequest{Suggest: s.Suggest, Severity: s.Severity}
	for _, a := range s.Args.Upgrades {
		u, err := upgrade(a, s.Ecosystem)
		if err != nil {
			return err
		}
		req.Upgrades = append(req.Upgrades, u)
	}
	if len(req.Upgrades) == 0 && len(req.Suggest) == 0 {
		req.Suggest = []string{"vulnerabilities", "pqc"}
	}
	var out api.Simulation
	if err := s.cli.callProject("POST", req, &out, "scans", s.Args.Scan, "simulate"); err != nil {
		return err
	}
	return s.cli.showSimulation(out)
}

func (c *CLI) showSimulation(d api.Simulation) error {
	if c.global.JSON {
		return c.show(d, nil, nil)
	}
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	var upgrades, vulns, steps, left [][]string
	for _, u := range d.Upgrades {
		to := u.To
		if u.Major {
			to += " (major)"
		}
		upgrades = append(upgrades, []string{u.Component, u.Ecosystem, u.From, to, number(u.Resolves), number(u.Introduces), number(u.Enables)})
	}
	for _, v := range d.Vulnerabilities {
		exploited := ""
		if v.Exploited {
			exploited = "yes"
		}
		vulns = append(vulns, []string{v.Change, v.ID, v.Severity, exploited, development(v.Component, v.Development), v.Version})
	}
	for _, x := range d.PQC {
		where := x.Component
		if where == "" {
			where = "(the target)"
		}
		if x.Module != "" {
			where += ", in " + x.Module
		}
		steps = append(steps, []string{x.State, strings.ReplaceAll(x.Kind, "-", " "), strings.Join(x.Assets, ", "), where, strings.Join(x.With, ", ")})
	}
	for _, x := range d.Left {
		left = append(left, []string{strings.TrimSpace(x.Component + " " + x.Version), few(x.Vulnerabilities, 3), x.Reason})
	}
	for _, s := range []struct {
		title, none string
		header      []string
		rows        [][]string
	}{
		{"UPGRADES", "upgrades: none to suggest", []string{"COMPONENT", "ECOSYSTEM", "FROM", "TO", "RESOLVES", "INTRODUCES", "ENABLES"}, upgrades},
		{"VULNERABILITIES", "vulnerabilities: no changes", []string{"CHANGE", "VULNERABILITY", "SEVERITY", "EXPLOITED", "COMPONENT", "VERSION"}, vulns},
		{"POST-QUANTUM PLAN", "", []string{"STATE", "KIND", "ASSETS", "USED BY", "WITH"}, steps},
		{"NOT SOLVED", "", []string{"COMPONENT", "VULNERABILITIES", "WHY"}, left},
	} {
		if len(s.rows) == 0 {
			if s.none != "" && (s.title != "VULNERABILITIES" || !slices.Contains(d.Unchecked, "vulnerabilities")) {
				fmt.Fprintf(c.Stdout, "%s\n\n", s.none)
			}
			continue
		}
		fmt.Fprintln(c.Stdout, s.title)
		if err := c.show(nil, s.header, s.rows); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout)
	}
	if d.Before != nil && d.After != nil {
		fmt.Fprintf(c.Stdout, "vulnerabilities before: %s\nvulnerabilities after:  %s\n", tally(d.Before), tally(d.After))
	}
	for _, n := range d.Notes {
		fmt.Fprintln(c.Stdout, "note:", printable(n))
	}
	return nil
}

func tally(v *api.VulnSummary) string {
	return fmt.Sprintf("%d critical, %d high, %d medium, %d low, %d unknown; %d exploited", v.Critical, v.High, v.Medium, v.Low, v.Unknown, v.Exploited)
}

func few(names []string, most int) string {
	if n := len(names); n > most {
		return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", n-most)
	}
	return strings.Join(names, ", ")
}
