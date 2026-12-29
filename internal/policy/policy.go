// Package policy decides whether the result of a scan is acceptable, with rules written in Rego
// (https://www.openpolicyagent.org/docs/policy-language). The rules come from the users: they
// cannot use the network or read anything but the scan, and have a time limit.
package policy

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/joeg-ita/chark/pkg/model"
)

// Package is the one that every policy must have.
const Package = "chark"

const (
	timeout = 10 * time.Second
	// maxMessages is how many violations are kept of each policy.
	maxMessages = 1000
	maxLength   = 1000
)

// Levels of a violation: only a denial fails the check.
const (
	Deny = "deny"
	Warn = "warn"
)

// ErrInvalid means that a policy is wrong, or that it failed.
var ErrInvalid = errors.New("invalid policy")

// Policy is a Rego module with its name.
type Policy struct {
	Name, Rego string
	Global     bool // of the server, not of the project
}

// Violation is something that a policy does not accept.
type Violation struct {
	Policy, Level, Message string
	Global                 bool
	// Rest stands for violations that were too many to be listed: nobody can accept them.
	Rest bool
}

// slots limits the evaluations at once: each can use a processor for as long as the limit.
var slots = make(chan struct{}, 2)

// capabilities are the functions of Rego without those that reach outside of the scan. The
// time stays: certificates and deadlines need it.
func capabilities() *ast.Capabilities {
	c := ast.CapabilitiesForThisVersion()
	c.Builtins = slices.DeleteFunc(c.Builtins, func(b *ast.Builtin) bool {
		return b.IsNondeterministic() && b.Name != ast.NowNanos.Name || b.Name == "opa.runtime" || b.Name == "http.send" || strings.HasPrefix(b.Name, "net.lookup")
	})
	c.AllowNet = []string{}
	return c
}

// Check reports what is wrong in a policy before it is used.
func Check(p Policy) error {
	_, err := compile(p)
	return err
}

func compile(p Policy) (*ast.Compiler, error) {
	m, err := ast.ParseModuleWithOpts(p.Name+".rego", p.Rego, ast.ParserOptions{Capabilities: capabilities(), RegoVersion: ast.RegoV1})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if m == nil { // only comments
		return nil, fmt.Errorf("%w %s: it is empty", ErrInvalid, p.Name)
	}
	if got := strings.TrimPrefix(m.Package.Path.String(), "data."); got != Package {
		return nil, fmt.Errorf("%w %s: the package must be %s, not %s", ErrInvalid, p.Name, Package, got)
	}
	if !slices.ContainsFunc(m.Rules, func(r *ast.Rule) bool {
		n := r.Head.Ref()[0].Value.String()
		return n == `"`+Deny+`"` || n == `"`+Warn+`"` || n == Deny || n == Warn
	}) {
		return nil, fmt.Errorf("%w %s: it has no rule deny or warn, so it would accept anything", ErrInvalid, p.Name)
	}
	c := ast.NewCompiler().WithCapabilities(capabilities()).WithStrict(true)
	if c.Compile(map[string]*ast.Module{p.Name + ".rego": m}); c.Failed() {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, c.Errors)
	}
	return c, nil
}

// Evaluate applies the policies to a scan, each by itself. An error is never an approval.
func Evaluate(ctx context.Context, s *model.Scan, policies []Policy, now time.Time) ([]Violation, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	input, err := ast.ValueFromReader(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	out := []Violation{}
	for _, p := range policies {
		c, err := compile(p)
		if err != nil {
			return nil, err
		}
		found, err := run(ctx, p, c, input, now)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func run(ctx context.Context, p Policy, c *ast.Compiler, input ast.Value, now time.Time) ([]Violation, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rs, err := rego.New(rego.Query("data."+Package), rego.Compiler(c), rego.ParsedInput(input), rego.StrictBuiltinErrors(true), rego.Time(now)).Eval(limited)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case limited.Err() != nil:
		return nil, fmt.Errorf("%w %s: it did not finish in %s", ErrInvalid, p.Name, timeout)
	case err != nil:
		return nil, fmt.Errorf("%w %s: %w", ErrInvalid, p.Name, err)
	case len(rs) == 0:
		return nil, fmt.Errorf("%w %s: no result", ErrInvalid, p.Name)
	}
	rules, _ := rs[0].Expressions[0].Value.(map[string]any)
	var out []Violation
	for _, level := range []string{Deny, Warn} {
		v, ok := rules[level]
		if !ok {
			continue // no rule of this level
		}
		list, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("%w %s: %s must be a set of messages: write %s contains msg if { ... }", ErrInvalid, p.Name, level, level)
		}
		var messages []string
		for _, x := range list {
			if o, ok := x.(map[string]any); ok {
				x = o["msg"]
			}
			msg, ok := x.(string)
			if !ok || msg == "" {
				return nil, fmt.Errorf(`%w %s: each %s must be a text, or an object with a text in "msg"`, ErrInvalid, p.Name, level)
			}
			if r := []rune(msg); len(r) > maxLength {
				msg = string(r[:maxLength]) + "…"
			}
			messages = append(messages, msg)
		}
		slices.Sort(messages)
		for _, m := range messages[:min(len(messages), maxMessages)] {
			out = append(out, Violation{Policy: p.Name, Level: level, Message: m, Global: p.Global})
		}
		if n := len(messages) - maxMessages; n > 0 {
			out = append(out, Violation{Policy: p.Name, Level: level, Message: fmt.Sprintf("… and %d more", n), Global: p.Global, Rest: true})
		}
	}
	return out, nil
}

// Compare orders the violations: the denials first.
func Compare(a, b Violation) int {
	return cmp.Or(strings.Compare(a.Level, b.Level), strings.Compare(a.Policy, b.Policy), strings.Compare(a.Message, b.Message))
}
