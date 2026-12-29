package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// policyScope chooses between the policies of the project and those of the server.
type policyScope struct {
	Global bool `long:"global" description:"of the server, that every project must respect, instead of the project"`
}

func (p policyScope) call(c *CLI, method string, in, out any, parts ...string) error {
	parts = append([]string{"policies"}, parts...)
	if p.Global {
		return c.call(method, client.Path(parts...), in, out)
	}
	return c.callProject(method, in, out, parts...)
}

type policyListCmd struct {
	cli *CLI
	policyScope
}

// Execute implements flags.Commander.
func (p *policyListCmd) Execute([]string) error {
	var l api.PolicyList
	if err := p.call(p.cli, "GET", nil, &l); err != nil {
		return err
	}
	return p.cli.show(l.Items, []string{"NAME", "OF", "UPDATED", "BY"}, rows(l.Items, func(p api.Policy) []string {
		return []string{p.Name, scopeName(p.Global), when(&p.UpdatedAt), p.CreatedBy}
	}))
}

func scopeName(global bool) string {
	if global {
		return "server"
	}
	return "project"
}

type policyNameCmd struct {
	cli *CLI
	policyScope
	run  func(p *policyNameCmd) error
	Args struct {
		Name string `positional-arg-name:"name" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (p *policyNameCmd) Execute([]string) error { return p.run(p) }

func policyShow(p *policyNameCmd) error {
	var l api.PolicyList
	if err := p.call(p.cli, "GET", nil, &l); err != nil {
		return err
	}
	for _, v := range l.Items {
		if v.Name == p.Args.Name && v.Global == p.Global {
			_, err := io.WriteString(p.cli.Stdout, strings.TrimRight(v.Rego, "\n")+"\n")
			return err
		}
	}
	return fmt.Errorf("the %s has no policy %q", scopeName(p.Global), p.Args.Name)
}

func policyRemove(p *policyNameCmd) error {
	return p.cli.done(p.call(p.cli, "DELETE", nil, nil, p.Args.Name), "policy %s removed", p.Args.Name)
}

type policySetCmd struct {
	cli *CLI
	policyScope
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
	return p.cli.done(p.call(p.cli, "PUT", api.SetPolicyRequest{Rego: string(b)}, nil, p.Args.Name), "policy %s saved", p.Args.Name)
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

// policyCheck applies the policies of the server and of the project to a scan.
func (c *CLI) policyCheck(scan string, w io.Writer) error {
	var r api.PolicyResult
	if err := c.callProject("GET", nil, &r, "scans", scan, "policy"); err != nil {
		return err
	}
	return c.policyResult(r, w)
}

func (c *CLI) policyResult(r api.PolicyResult, w io.Writer) error {
	if len(r.Policies) == 0 {
		return errors.New("the project has no policies, and the server neither: chark policy set adds one") // it must not look like a pass
	}
	denied := 0
	if c.global.JSON && w == c.Stdout {
		if err := c.show(r, nil, nil); err != nil {
			return err
		}
		w = io.Discard
	}
	for _, v := range r.Violations {
		name := v.Policy
		if v.Global {
			name += " (server)"
		}
		if e := v.Exception; e != nil {
			fmt.Fprintf(w, "accepted  %s: %s (until %s, by %s: %s)\n", printable(name), printable(v.Message), e.ExpiresAt.Local().Format(time.DateOnly), printable(cmp.Or(e.CreatedBy, "?")), printable(e.Reason))
			continue
		}
		if v.Level == "deny" {
			denied++
		}
		fmt.Fprintf(w, "%s  %s: %s\n", v.Level, printable(name), printable(v.Message))
	}
	if !r.Passed {
		return exitCode{ExitPolicy, fmt.Errorf("the policies deny this scan: %d violations", denied)}
	}
	fmt.Fprintf(w, "accepted by: %s\n", printable(strings.Join(r.Policies, ", ")))
	return nil
}

func (c *CLI) exceptionList() error {
	var l api.ExceptionList
	if err := c.callProject("GET", nil, &l, "exceptions"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"ID", "POLICY", "OF", "TARGET", "UNTIL", "BY", "MESSAGE", "REASON"}, rows(l.Items, func(e api.Exception) []string {
		until := e.ExpiresAt.Local().Format(time.DateOnly)
		if e.Expired {
			until += " expired"
		}
		return []string{e.ID, e.Policy, scopeName(e.Global), cmp.Or(e.Target, "all"), until, e.CreatedBy, e.Message, e.Reason}
	}))
}

type exceptionAddCmd struct {
	cli    *CLI
	Reason string `long:"reason" required:"yes" description:"why the violation is accepted"`
	Days   int    `long:"days" required:"yes" description:"for how many days, 365 at most"`
	Target string `short:"t" long:"target" value-name:"SLUG" description:"only for this target (default: every one of the project)"`
	Global bool   `long:"global" description:"the policy is of the server: only a security-admin can"`
	Args   struct {
		Policy  string `positional-arg-name:"policy"`
		Message string `positional-arg-name:"message" description:"that of the violation, whole, as chark policy check shows it"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (e *exceptionAddCmd) Execute([]string) error {
	if e.Days < 1 || e.Days > 365 {
		return errors.New("--days must be between 1 and 365")
	}
	in := api.CreateExceptionRequest{Policy: e.Args.Policy, Message: e.Args.Message, Global: e.Global, Target: e.Target, Reason: e.Reason, ExpiresAt: time.Now().AddDate(0, 0, e.Days)}
	var out api.Exception
	if err := e.cli.callProject("POST", in, &out, "exceptions"); err != nil {
		return err
	}
	if e.cli.global.JSON {
		return e.cli.show(out, nil, nil)
	}
	return e.cli.done(nil, "exception %s until %s", out.ID, out.ExpiresAt.Local().Format(time.DateOnly))
}

func (c *CLI) exceptionRemove(id string) error {
	return c.done(c.callProject("DELETE", nil, nil, "exceptions", id), "exception %s removed", id)
}
