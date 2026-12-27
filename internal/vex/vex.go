// Package vex reads, applies and writes OpenVEX documents: statements about whether a product is
// affected by a vulnerability (https://github.com/openvex/spec, version 0.2.0).
package vex

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
)

const (
	context = "https://openvex.dev/ns/v0.2.0"
	// notPresent is what a scan can check by itself.
	notPresent = "vulnerable_code_not_present"
)

var (
	statuses       = []string{model.StatusNotAffected, model.StatusAffected, model.StatusFixed, model.StatusInvestigating}
	justifications = []string{"component_not_present", notPresent, "vulnerable_code_not_in_execute_path",
		"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
)

// SourcePrefix comes before the name of a document in the source of an assessment.
const SourcePrefix = "vex:"

// Document is an OpenVEX document.
type Document struct {
	Context     string      `json:"@context"`
	ID          string      `json:"@id"`
	Author      string      `json:"author"`
	Role        string      `json:"role,omitempty"`
	Timestamp   *time.Time  `json:"timestamp"`
	LastUpdated *time.Time  `json:"last_updated,omitempty"`
	Version     int         `json:"version"`
	Tooling     string      `json:"tooling,omitempty"`
	Statements  []Statement `json:"statements"`
}

// Statement says the status of some products for a vulnerability.
type Statement struct {
	ID              string        `json:"@id,omitempty"`
	Version         int           `json:"version,omitempty"`
	Vulnerability   Vulnerability `json:"vulnerability"`
	Timestamp       *time.Time    `json:"timestamp,omitempty"`
	LastUpdated     *time.Time    `json:"last_updated,omitempty"`
	Products        []Product     `json:"products,omitempty"`
	Status          string        `json:"status"`
	Supplier        string        `json:"supplier,omitempty"`
	StatusNotes     string        `json:"status_notes,omitempty"`
	Justification   string        `json:"justification,omitempty"`
	ImpactStatement string        `json:"impact_statement,omitempty"`
	ActionStatement string        `json:"action_statement,omitempty"`
	ActionTimestamp *time.Time    `json:"action_statement_timestamp,omitempty"`
}

// Vulnerability is named as in any database.
type Vulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// Component is something identified by a purl.
type Component struct {
	ID          string            `json:"@id,omitempty"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// Product is a component with the parts of it that a statement is about, if not all.
type Product struct {
	Component
	Subcomponents []Component `json:"subcomponents,omitempty"`
}

// Parse reads a document, refusing what the format does not allow and the statements that
// could not be applied to anything.
func Parse(b []byte) (*Document, error) {
	d := &Document{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(d); err != nil {
		return nil, fmt.Errorf("not an OpenVEX document: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("not an OpenVEX document: there is more after the end")
	}
	switch {
	case !strings.HasPrefix(d.Context, "https://openvex.dev/ns"):
		return nil, errors.New("not an OpenVEX document: @context must be " + context)
	case d.ID == "" || d.Author == "" || d.Timestamp == nil || d.Version < 1:
		return nil, errors.New("@id, author, timestamp and version are required")
	case len(d.Statements) == 0:
		return nil, errors.New("there are no statements")
	}
	for i, s := range d.Statements {
		if err := s.check(); err != nil {
			return nil, fmt.Errorf("statement %d: %w", i+1, err)
		}
	}
	return d, nil
}

func (s Statement) check() error {
	switch {
	case s.Vulnerability.Name == "":
		return errors.New("the name of the vulnerability is missing")
	case !slices.Contains(statuses, s.Status):
		return fmt.Errorf("unknown status %q", s.Status)
	case s.Justification != "" && !slices.Contains(justifications, s.Justification):
		return fmt.Errorf("unknown justification %q", s.Justification)
	case s.Status == model.StatusNotAffected && s.Justification == "" && s.ImpactStatement == "":
		return errors.New("not_affected needs a justification or an impact_statement")
	case s.Status == model.StatusAffected && s.ActionStatement == "":
		return errors.New("affected needs an action_statement")
	case len(s.Products) == 0:
		return errors.New("no products: it would not apply to anything")
	}
	for _, p := range s.Products {
		for _, c := range append([]Component{p.Component}, p.Subcomponents...) {
			if _, err := c.purl(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c Component) purl() (packageurl.PackageURL, error) {
	id := cmp.Or(c.Identifiers["purl"], c.ID)
	p, err := packageurl.FromString(id)
	if err != nil {
		return p, fmt.Errorf("%q is not a purl: products and subcomponents must have one, as @id or in identifiers", id)
	}
	return p, nil
}

// is reports whether a purl names a component. Without a version it is any of them.
func (c Component) is(purl string) bool {
	want, err := c.purl()
	if err != nil {
		return false
	}
	got, err := packageurl.FromString(purl)
	return err == nil && want.Type == got.Type && want.Namespace == got.Namespace && want.Name == got.Name &&
		(want.Version == "" || want.Version == got.Version)
}

// Named is a document of a project.
type Named struct {
	Name string
	*Document
}

// Apply gives the components of a scan the status that the documents say. The newest
// statement wins, and any wins over what chark found by itself, unless the scan disproves it.
func Apply(s *model.Scan, docs []Named) {
	type said struct {
		Statement
		source string
		at     time.Time
	}
	var all []said
	for _, d := range docs {
		for _, st := range d.Statements {
			at := cmp.Or(st.LastUpdated, st.Timestamp, d.LastUpdated, d.Timestamp)
			all = append(all, said{st, SourcePrefix + d.Name, *at})
		}
	}
	slices.SortStableFunc(all, func(a, b said) int { return a.at.Compare(b.at) })
	target := target(s)
	inside := map[string]bool{} // the purls of the scan
	for _, c := range s.Components {
		if c.PURL != "" {
			inside[c.PURL] = true
		}
	}
	// covers reports whether a product is this component, or is something that contains it.
	covers := func(p Product, purl string) bool {
		part := func() bool {
			return purl != "" && slices.ContainsFunc(p.Subcomponents, func(c Component) bool { return c.is(purl) })
		}
		switch {
		case p.is(target): // all of it, or some parts
			return len(p.Subcomponents) == 0 || part()
		case len(p.Subcomponents) == 0:
			return purl != "" && p.is(purl)
		}
		for in := range inside {
			if p.is(in) {
				return part()
			}
		}
		return false
	}
	for _, v := range s.Vulnerabilities {
		names := append([]string{v.ID}, v.Aliases...)
		for i := range v.Affects {
			a := &v.Affects[i]
			c := s.Component(a.Component)
			if c == nil {
				continue
			}
			for _, st := range all {
				if !slices.Contains(names, st.Vulnerability.Name) && !slices.ContainsFunc(st.Vulnerability.Aliases, func(n string) bool { return slices.Contains(names, n) }) ||
					!slices.ContainsFunc(st.Products, func(p Product) bool { return covers(p, c.PURL) }) {
					continue
				}
				if st.Status == model.StatusNotAffected && st.Justification == notPresent && len(a.Linked) > 0 {
					s.Warn(st.source, "", fmt.Sprintf("%s in %s: the statement that the vulnerable code is not present was ignored, because it is there: %s", v.ID, c.Name, strings.Join(a.Linked, ", ")))
					continue
				}
				a.Assessment = &model.Assessment{Status: st.Status, Justification: st.Justification, Source: st.source,
					Statement: cmp.Or(st.ImpactStatement, st.ActionStatement, st.StatusNotes)}
			}
		}
	}
}

// target is the purl of what was scanned.
func target(s *model.Scan) string {
	return packageurl.NewPackageURL(packageurl.TypeGeneric, "", s.Metadata.Target.Name, "", nil, "").ToString()
}

// ErrNothing means that there is no vulnerability to make statements about.
var ErrNothing = errors.New("the scan has no vulnerabilities to make statements about")

// Generate writes what is known of each vulnerability. What nobody assessed is under
// investigation: that a version is affected does not say that the product is.
func Generate(s *model.Scan) (*Document, error) {
	at := s.Metadata.Date()
	d := &Document{Context: context, Author: s.Metadata.Tool.Name, Role: "Automated analysis", Timestamp: &at, Version: 1,
		Tooling: s.Metadata.Tool.Name + " " + s.Metadata.Tool.Version}
	for _, v := range s.Vulnerabilities {
		index := map[string]int{} // statements of this vulnerability
		for _, a := range v.Affects {
			c := s.Component(a.Component)
			if c == nil || c.PURL == "" {
				continue // the format has no other name for it
			}
			st := Statement{Vulnerability: Vulnerability{Name: v.ID, Description: v.Summary, Aliases: v.Aliases}, Status: model.StatusInvestigating}
			if len(a.Linked) > 0 {
				st.StatusNotes = "Vulnerable functions in the binary: " + strings.Join(a.Linked, ", ")
			}
			if x := a.Assessment; x != nil {
				st.Status, st.Justification, st.StatusNotes = x.Status, x.Justification, "According to "+x.Source
				switch x.Status {
				case model.StatusNotAffected:
					st.ImpactStatement = x.Statement
				case model.StatusAffected:
					st.ActionStatement = x.Statement
				}
			}
			key := fmt.Sprint(st.Status, "|", st.Justification, "|", st.StatusNotes, "|", st.ImpactStatement, st.ActionStatement)
			i, ok := index[key]
			if !ok {
				i = len(d.Statements)
				index[key] = i
				st.Products = []Product{{Component: Component{ID: target(s)}}}
				d.Statements = append(d.Statements, st)
			}
			p := &d.Statements[i].Products[0]
			if part := (Component{ID: c.PURL}); !slices.ContainsFunc(p.Subcomponents, func(o Component) bool { return o.ID == part.ID }) {
				p.Subcomponents = append(p.Subcomponents, part)
			}
		}
	}
	if len(d.Statements) == 0 {
		return nil, ErrNothing
	}
	// The same scan gives the same document.
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	d.ID = "https://openvex.dev/docs/chark/" + hex.EncodeToString(sum[:16])
	return d, nil
}
