// Package pqc assesses the readiness of a scan for post-quantum cryptography: what a quantum
// computer breaks, until when each profile allows it, and what to do about it. The rules are
// data, in profiles.
package pqc

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
)

// Uses of an algorithm. A key of RSA or on an elliptic curve can have both the first two.
const (
	useKey       = "key-establishment"
	useSignature = "signature"
	useCipher    = "cipher"
	useHash      = "hash"
	useMAC       = "mac"
	useKDF       = "kdf"
	useOther     = "other"
)

var uses = []string{useKey, useSignature, useCipher, useHash, useMAC, useKDF, useOther}

// Profile is a set of rules: the first that matches an algorithm gives the verdict.
type Profile struct {
	ID      string
	Title   string
	Source  string
	Edition string
	Checked string // when the rules were compared with the source
	// Replace says what to use instead, by use.
	Replace map[string]string
	Rules   []Rule
}

// Rule gives a status, or the phases to come.
type Rule struct {
	Match  Match
	Status string
	Now    string // the status before the first phase, "transition" if empty
	Phases []Phase
	Note   string
}

// Match says which algorithms a rule is for: all the conditions given must hold.
type Match struct {
	Vulnerable bool     // to a quantum computer
	Use        []string // one of these
	Names      []string
	Families   []string
	Parameters []string
	Hashes     []string // the algorithm itself, or the hash it is based on
	Below      int      // the classical strength is known, and lower
}

// Phase is what an algorithm becomes after a day.
type Phase struct {
	After  string
	Status string
}

//go:embed profiles/*.yaml
var files embed.FS

// Builtin returns the profiles that chark has.
func Builtin() []*Profile {
	list, err := files.ReadDir("profiles")
	if err != nil {
		panic(err)
	}
	var out []*Profile
	for _, f := range list {
		b, err := files.ReadFile("profiles/" + f.Name())
		if err != nil {
			panic(err)
		}
		p, err := Parse(b)
		if err != nil {
			panic(fmt.Errorf("%s: %w", f.Name(), err)) // embedded: the tests read them too
		}
		out = append(out, p)
	}
	return out
}

// Load reads a profile from a file.
func Load(path string) (*Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse reads and checks a profile. A mistake is an error: a rule that never matches would
// make something look allowed.
func Parse(b []byte) (*Profile, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	p := &Profile{}
	if err := dec.Decode(p); err != nil {
		return nil, err
	}
	if p.ID == "" || strings.ContainsAny(p.ID, ", \t\n") || p.Title == "" || len(p.Rules) == 0 {
		return nil, errors.New("a profile needs an id without spaces or commas, a title and rules")
	}
	for use, name := range p.Replace {
		if !slices.Contains(uses, use) {
			return nil, fmt.Errorf("replace: unknown use %q", use)
		}
		if _, ok := kb.Find(name); !ok {
			return nil, fmt.Errorf("replace: unknown algorithm %q", name)
		}
	}
	for i, r := range p.Rules {
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return p, nil
}

func (r *Rule) check() error {
	m := r.Match
	if !m.Vulnerable && m.Below == 0 && len(m.Use)+len(m.Names)+len(m.Families)+len(m.Parameters)+len(m.Hashes) == 0 {
		return errors.New("it matches everything")
	}
	for _, u := range m.Use {
		if !slices.Contains(uses, u) {
			return fmt.Errorf("unknown use %q", u)
		}
	}
	for _, n := range slices.Concat(m.Names, m.Hashes) {
		if a, ok := kb.Find(n); !ok || a.Name != n {
			return fmt.Errorf("unknown algorithm %q", n)
		}
	}
	if (r.Status == "") == (len(r.Phases) == 0) {
		return errors.New("either a status or phases")
	}
	statuses := []string{r.Status, r.Now}
	last := ""
	for _, ph := range r.Phases {
		if _, err := time.Parse(time.DateOnly, ph.After); err != nil || ph.After <= last || ph.Status == "" {
			return fmt.Errorf("the phases need a status and growing dates such as 2030-12-31, not %q", ph.After)
		}
		last = ph.After
		statuses = append(statuses, ph.Status)
	}
	for _, s := range statuses {
		if s != "" && !slices.Contains(model.PQCStatuses, s) {
			return fmt.Errorf("unknown status %q", s)
		}
	}
	return nil
}

func (m *Match) ok(a *algorithm, use string) bool {
	has := func(list []string, v string) bool { return list == nil || slices.Contains(list, v) }
	return (!m.Vulnerable || a.quantum == model.QuantumVulnerable) &&
		has(m.Use, use) && has(m.Names, a.name) && has(m.Families, a.Family) && has(m.Parameters, a.Parameter) &&
		(m.Hashes == nil || slices.Contains(m.Hashes, a.name) || slices.Contains(m.Hashes, a.Hash)) &&
		(m.Below == 0 || a.ClassicalLevel != nil && *a.ClassicalLevel < m.Below)
}

// verdict returns what the profile says of an algorithm on a day, nil if nothing.
func (p *Profile) verdict(a *algorithm, day string) *model.PQCVerdict {
	var worst *model.PQCVerdict
	for _, use := range a.uses {
		for _, r := range p.Rules {
			if !r.Match.ok(a, use) {
				continue
			}
			v := r.on(day)
			v.Profile = p.ID
			if worst == nil || model.ComparePQC(v.Status, v.Deadline, worst.Status, worst.Deadline) < 0 {
				worst = v
			}
			break
		}
	}
	return worst
}

func (r *Rule) on(day string) *model.PQCVerdict {
	v := &model.PQCVerdict{Status: r.Status, Note: r.Note}
	if r.Status == "" {
		v.Status = model.PQCTransition
		if r.Now != "" {
			v.Status = r.Now
		}
	}
	for _, ph := range r.Phases {
		if day > ph.After {
			v.Status = ph.Status
		}
		switch ph.Status {
		case model.PQCDeprecated:
			v.Deprecated = ph.After
		case model.PQCDisallowed:
			v.Deadline = ph.After
		}
	}
	return v
}
