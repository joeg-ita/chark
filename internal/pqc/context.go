package pqc

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/joeg-ita/chark/internal/glob"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Purposes of a use that protects nothing.
const (
	purposeChecksum   = "checksum"
	purposeIdentifier = "identifier"
	purposeUnused     = "unused"
	purposeTest       = "test"
)

var (
	purposes  = []string{purposeChecksum, purposeIdentifier, purposeUnused, purposeTest}
	exposures = []string{"internet", "internal", "offline"} // from the worst
	lifetimes = regexp.MustCompile(`^([1-9][0-9]{0,2})([my])$`)
)

// Limits of a document: every report reads them all.
const (
	maxStatements = 200
	maxPaths      = 50
)

// Statement is a declaration of a project, from one of its documents.
type Statement struct {
	Document string
	api.CryptoStatement
}

// CheckContext says what is wrong with a document.
func CheckContext(c api.CryptoContext) error {
	if n := len(c.Statements); n == 0 || n > maxStatements {
		return fmt.Errorf("statements: from 1 to %d", maxStatements)
	}
	for i, s := range c.Statements {
		if err := checkStatement(s); err != nil {
			return fmt.Errorf("statement %d: %w", i+1, err)
		}
	}
	return nil
}

func checkStatement(s api.CryptoStatement) error {
	text := func(v string, most int) bool {
		return strings.TrimSpace(v) != "" && len(v) <= most && !strings.ContainsFunc(v, unicode.IsControl)
	}
	switch {
	case !text(s.Asset, 200):
		return errors.New("asset is required: the name of an algorithm, a protocol, a certificate or a key")
	case len(s.Paths) == 0 || len(s.Paths) > maxPaths:
		return fmt.Errorf("paths: from 1 to %d, where ** is every file", maxPaths)
	case !text(strings.ReplaceAll(s.Reason, "\n", " "), 2000):
		return errors.New("reason is required")
	case s.Purpose != "" && !slices.Contains(purposes, s.Purpose):
		return fmt.Errorf("purpose must be one of: %s", strings.Join(purposes, ", "))
	case s.Exposure != "" && !slices.Contains(exposures, s.Exposure):
		return fmt.Errorf("exposure must be one of: %s", strings.Join(exposures, ", "))
	case s.Lifetime != "" && !lifetimes.MatchString(s.Lifetime):
		return errors.New("lifetime must be like 15y or 18m")
	case s.Purpose != "" && (s.Lifetime != "" || s.Exposure != ""):
		return fmt.Errorf("with the purpose %s nothing is protected: lifetime and exposure do not belong there", s.Purpose)
	case s.Purpose == "" && s.Lifetime == "" && s.Exposure == "":
		return errors.New("purpose, lifetime or exposure is required")
	}
	for _, p := range s.Paths {
		if _, err := path.Match(p, ""); err != nil || !text(p, 500) {
			return fmt.Errorf("invalid path %q", p)
		}
	}
	if d, err := time.Parse(time.DateOnly, s.Expires); err != nil || d.Year() < 2000 {
		return errors.New("expires is required: a day like 2027-12-31")
	}
	return nil
}

// Expired tells whether a statement does not count any more on a day.
func Expired(s api.CryptoStatement, day time.Time) bool {
	return s.Expires < day.UTC().Format(time.DateOnly)
}

// before returns the day that comes a lifetime before another one, or the last of its month if
// that is shorter.
func before(day, lifetime string) string {
	d, err := time.Parse(time.DateOnly, day)
	n := months(lifetime)
	if err != nil || n == 0 {
		return ""
	}
	first := time.Date(d.Year(), d.Month()-time.Month(n), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1).Day()
	return first.AddDate(0, 0, min(d.Day(), last)-1).Format(time.DateOnly)
}

// declared is what the statements say of a use.
type declared struct {
	harmless bool
	lifetime string // the longest
	exposure string // the worst
}

func (d *declared) add(s Statement) {
	if s.Lifetime != "" && (d.lifetime == "" || months(s.Lifetime) > months(d.lifetime)) {
		d.lifetime = s.Lifetime
	}
	d.exposure = worst(d.exposure, s.Exposure)
}

func months(lifetime string) int {
	m := lifetimes.FindStringSubmatch(lifetime)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	if m[2] == "y" {
		n *= 12
	}
	return n
}

func worst(a, b string) string {
	if a == "" || b != "" && slices.Index(exposures, b) < slices.Index(exposures, a) {
		return b
	}
	return a
}

// context reads the statements that count on the day of the assessment.
func (as *assessor) context(statements []Statement, day time.Time) {
	for _, s := range statements {
		if s.Target != "" && s.Target != as.target {
			continue
		}
		c := model.PQCContext{Document: s.Document, Asset: s.Asset, Paths: s.Paths, Purpose: s.Purpose, Lifetime: s.Lifetime, Exposure: s.Exposure, Reason: s.Reason, Expires: s.Expires,
			State: model.ContextUnmatched}
		if Expired(s.CryptoStatement, day) {
			c.State = model.ContextExpired
		}
		as.out.Context = append(as.out.Context, c)
		as.statements = append(as.statements, s)
	}
	if len(as.statements) == 0 {
		return
	}
	as.declared = map[string][]declared{}
	for _, a := range as.scan.CryptoAssets {
		if len(a.Evidence) > 0 {
			as.declare(a)
		}
	}
}

// declare finds what is said of each use of an asset. Who says that something is protected is
// believed more than who says that nothing is.
func (as *assessor) declare(a *model.CryptoAsset) {
	names := as.names(a)
	of := make([]declared, len(a.Evidence))
	protects := make([]bool, len(a.Evidence))
	for i, s := range as.statements {
		c := &as.out.Context[i]
		if c.State == model.ContextExpired || !slices.ContainsFunc(names, func(n string) bool { return like(strings.ToLower(s.Asset), n) }) {
			continue
		}
		fits := s.Purpose != purposeChecksum && s.Purpose != purposeIdentifier || a.Algorithm != nil && (a.Algorithm.Primitive == "hash" || a.Algorithm.Primitive == "xof")
		for j, e := range a.Evidence {
			if !glob.Match(s.Paths, e.Location) {
				continue
			}
			if !fits {
				if c.State == model.ContextUnmatched {
					c.State = model.ContextInapplicable
				}
				continue
			}
			c.State = model.ContextApplied
			c.Places++
			if s.Purpose != "" {
				of[j].harmless = true
				continue
			}
			protects[j] = true
			of[j].add(s)
		}
	}
	for j := range of {
		of[j].harmless = of[j].harmless && !protects[j]
	}
	as.declared[a.ID] = of
}

// like matches a name; * is any text.
func like(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(name) < len(first)+len(last) || !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) {
		return false
	}
	name = name[len(first) : len(name)-len(last)]
	for _, p := range parts[1 : len(parts)-1] {
		_, after, ok := strings.Cut(name, p)
		if !ok {
			return false
		}
		name = after
	}
	return true
}

// names returns what an asset can be called, in lower case.
func (as *assessor) names(a *model.CryptoAsset) (out []string) {
	add := func(a *model.CryptoAsset) {
		if a == nil {
			return
		}
		out = append(out, strings.ToLower(a.Name))
		if a.Algorithm != nil && a.Algorithm.Family != "" {
			out = append(out, strings.ToLower(a.Algorithm.Family))
		}
	}
	add(a)
	switch {
	case a.Certificate != nil:
		add(as.scan.Asset(a.Certificate.PublicKey))
	case a.Material != nil:
		add(as.scan.Asset(a.Material.Algorithm))
	}
	return out
}

// said returns what is declared of the use i of an asset.
func (as *assessor) said(a *model.CryptoAsset, i int) declared {
	if of := as.declared[a.ID]; of != nil {
		return of[i]
	}
	return declared{}
}

// secret tells whether what an asset protects must stay secret after it is used: who records it
// today reads it when the algorithm is broken. A signature only has to hold when it is checked.
func secret(a *model.CryptoAsset) bool {
	switch kindOf(a) {
	case useKey, kindPublicKey, kindProtocol, kindKeys:
		return true
	}
	return false
}

// actBy is the day by which something must change, if what it protects must stay secret for a
// lifetime and the profiles do not trust it after the deadline.
func actBy(a *model.CryptoAsset, x *model.PQCAsset, d declared) string {
	if d.lifetime == "" || x.Deadline == "" || x.Quantum != model.QuantumVulnerable || !secret(a) {
		return ""
	}
	return before(x.Deadline, d.lifetime)
}

// apply adds to the assessment of an asset what is declared of all its uses.
func (as *assessor) apply(a *model.CryptoAsset, x *model.PQCAsset) {
	x.Harmless = len(as.statements) > 0
	for i := range a.Evidence {
		d := as.said(a, i)
		x.Harmless = x.Harmless && d.harmless
		x.ActBy = earlier(x.ActBy, actBy(a, x, d))
	}
}

func earlier(a, b string) string {
	if a == "" || b != "" && b < a {
		return b
	}
	return a
}

// urgency orders two steps with the same kind of evidence: first what is late by the lifetime of
// the data, then by the status, the day by which to act and who can reach it.
func (as *assessor) urgency(a, b model.PQCStep) int {
	late := func(st model.PQCStep) int {
		if st.ActBy != "" && st.ActBy < as.out.AsOf {
			return 0
		}
		return 1
	}
	reach := func(st model.PQCStep) int {
		if st.Exposure == "" {
			return 1 // not known: as inside
		}
		return slices.Index(exposures, st.Exposure)
	}
	return cmp.Or(late(a)-late(b), model.ComparePQC(a.Status, earlier(a.ActBy, a.Deadline), b.Status, earlier(b.ActBy, b.Deadline)), reach(a)-reach(b))
}
