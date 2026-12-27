package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/joeg-ita/chark/pkg/api"
)

func (c *CLI) policyList() error {
	var l api.PolicyList
	if err := c.callProject("GET", nil, &l, "policies"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"NAME", "UPDATED", "BY"}, rows(l.Items, func(p api.Policy) []string { return []string{p.Name, when(&p.UpdatedAt), p.CreatedBy} }))
}

func (c *CLI) policyShow(name string) error {
	var l api.PolicyList
	if err := c.callProject("GET", nil, &l, "policies"); err != nil {
		return err
	}
	for _, p := range l.Items {
		if p.Name == name {
			_, err := io.WriteString(c.Stdout, strings.TrimRight(p.Rego, "\n")+"\n")
			return err
		}
	}
	return fmt.Errorf("no policy %q", name)
}

func (c *CLI) policyRemove(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "policies", name), "policy %s removed", name)
}

type policySetCmd struct {
	cli  *CLI
	Args struct {
		Name string `positional-arg-name:"name" description:"lower-case letters, digits and dashes"`
		File string `positional-arg-name:"file" description:"Rego module, package chark"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (p *policySetCmd) Execute([]string) error {
	b, err := os.ReadFile(p.Args.File)
	if err != nil {
		return err
	}
	return p.cli.done(p.cli.callProject("PUT", api.SetPolicyRequest{Rego: string(b)}, nil, "policies", p.Args.Name), "policy %s saved", p.Args.Name)
}

type policyCheckCmd struct {
	cli  *CLI
	File string `long:"file" value-name:"FILE" description:"try this Rego module instead of the policies of the project; it is not saved"`
	Args struct {
		Scan string `positional-arg-name:"scan-id"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (p *policyCheckCmd) Execute([]string) error {
	c := p.cli
	if p.File == "" {
		return c.policyCheck(p.Args.Scan, c.Stdout)
	}
	b, err := os.ReadFile(p.File)
	if err != nil {
		return err
	}
	var r api.PolicyResult
	if err := c.callProject("POST", api.TestPolicyRequest{Rego: string(b)}, &r, "scans", p.Args.Scan, "policy"); err != nil {
		return err
	}
	return c.policyResult(r, c.Stdout)
}

// policyCheck applies the policies of the project to a scan.
func (c *CLI) policyCheck(scan string, w io.Writer) error {
	var r api.PolicyResult
	if err := c.callProject("GET", nil, &r, "scans", scan, "policy"); err != nil {
		return err
	}
	return c.policyResult(r, w)
}

func (c *CLI) policyResult(r api.PolicyResult, w io.Writer) error {
	if len(r.Policies) == 0 {
		return errors.New("the project has no policies: chark policy set adds one") // it must not look like a pass
	}
	denied := 0
	if c.global.JSON && w == c.Stdout {
		if err := c.show(r, nil, nil); err != nil {
			return err
		}
		w = io.Discard
	}
	for _, v := range r.Violations {
		if v.Level == "deny" {
			denied++
		}
		fmt.Fprintf(w, "%s  %s: %s\n", v.Level, printable(v.Policy), printable(v.Message))
	}
	if !r.Passed {
		return exitCode{ExitPolicy, fmt.Errorf("the policies deny this scan: %d violations", denied)}
	}
	fmt.Fprintf(w, "accepted by: %s\n", printable(strings.Join(r.Policies, ", ")))
	return nil
}
