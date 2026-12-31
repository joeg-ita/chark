package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/api"
)

type diffCmd struct {
	cli    *CLI
	FailOn string `long:"fail-on" choice:"critical" choice:"high" choice:"medium" choice:"low" choice:"unknown" choice:"kev" choice:"crypto" description:"exit with 1 if there are new vulnerabilities at least this severe; kev: new or newly known to be exploited; crypto: new uses of weak or quantum-vulnerable cryptography. Development dependencies do not count"`
	Args   struct {
		From string `positional-arg-name:"old-scan-id"`
		To   string `positional-arg-name:"new-scan-id"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (d *diffCmd) Execute([]string) error {
	c := d.cli
	var out api.ScanDiff
	if err := c.callProject("GET", nil, &out, "scans", d.Args.To, "diff", d.Args.From); err != nil {
		return err
	}
	if err := c.showDiff(out); err != nil {
		return err
	}
	return failOnDiff(d.FailOn, out)
}

func (c *CLI) showDiff(d api.ScanDiff) error {
	if c.global.JSON {
		return c.show(d, nil, nil)
	}
	versions := func(v []string) string { return strings.Join(v, ", ") }
	name := func(s string, dev bool) string {
		if dev {
			s += " (dev)"
		}
		return s
	}
	var components, vulns, crypto [][]string
	for _, x := range d.Components {
		components = append(components, []string{x.Change, name(x.Name, x.Development), x.Ecosystem, versions(x.From), versions(x.To)})
	}
	for _, x := range d.Vulnerabilities {
		exploited := ""
		if x.Exploited {
			exploited = "yes"
		}
		vulns = append(vulns, []string{x.Change, x.ID, x.Severity, exploited, name(x.Component, x.Development), x.Version, versions(x.Fixed), x.Cause})
	}
	for _, x := range d.Cryptography {
		change, by := x.Change, x.Component
		if x.Regression {
			change = "REGRESSION"
		}
		if x.Target {
			by = "(the target)"
		}
		if x.Linked {
			by += " (linked only)"
		}
		if x.Harmless {
			by += " (declared to protect nothing)"
		}
		crypto = append(crypto, []string{change, x.Asset, x.Type, x.Quantum, by})
	}
	for _, s := range []struct {
		title  string
		header []string
		rows   [][]string
	}{
		{"components", []string{"CHANGE", "COMPONENT", "ECOSYSTEM", "FROM", "TO"}, components},
		{"vulnerabilities", []string{"CHANGE", "VULNERABILITY", "SEVERITY", "EXPLOITED", "COMPONENT", "VERSION", "FIXED IN", "CAUSE"}, vulns},
		{"cryptography", []string{"CHANGE", "ASSET", "TYPE", "QUANTUM", "USED BY"}, crypto},
	} {
		if len(s.rows) == 0 {
			if !slices.Contains(d.Unchecked, s.title) {
				fmt.Fprintf(c.Stdout, "%s: no changes\n\n", s.title)
			}
			continue
		}
		if err := c.show(nil, s.header, s.rows); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout)
	}
	for _, n := range d.Notes {
		fmt.Fprintln(c.Stdout, "note:", printable(n))
	}
	return nil
}

// failOnDiff applies --fail-on. What was not compared is an error: it must not look like a pass.
func failOnDiff(threshold string, d api.ScanDiff) error {
	if threshold == "" {
		return nil
	}
	severities := []string{"critical", "high", "medium", "low", "unknown"}
	n, what := 0, "new vulnerabilities"
	var missing []string
	switch threshold {
	case "crypto":
		what = "new uses of weak or quantum-vulnerable cryptography"
		for _, x := range d.Cryptography {
			if x.Regression {
				n++
			}
		}
		if slices.Contains(d.Unchecked, "cryptography") {
			missing = []string{"cryptography"}
		}
	default:
		for _, x := range d.Vulnerabilities {
			hit := x.Exploited
			if threshold != "kev" {
				hit = x.Change == "new" && slices.Index(severities, cmp.Or(x.Severity, "unknown")) <= slices.Index(severities, threshold)
			}
			if hit && x.Change != "resolved" && !x.Development {
				n++
			}
		}
		if threshold == "kev" {
			what = "vulnerabilities newly known to be exploited"
		}
		missing = slices.DeleteFunc(slices.Clone(d.Unchecked), func(u string) bool { return u == "cryptography" || u == "kev" && threshold != "kev" })
	}
	if n > 0 {
		return exitCode{ExitPolicy, fmt.Errorf("--fail-on %s: %d %s", threshold, n, what)}
	}
	if len(missing) > 0 {
		return fmt.Errorf("--fail-on %s: not compared: %s", threshold, strings.Join(missing, ", "))
	}
	return nil
}
