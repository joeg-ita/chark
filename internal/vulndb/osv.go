package vulndb

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

// osv is a record in the format of https://ossf.github.io/osv-schema/, as far as it is used.
type osv struct {
	ID        string        `json:"id"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"` // what an advisory of a distribution is about
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Published *time.Time    `json:"published"`
	Modified  *time.Time    `json:"modified"`
	Withdrawn *time.Time    `json:"withdrawn"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Severity []osvSeverity `json:"severity"`
		Ranges   []struct {
			Type   string  `json:"type"`
			Events []Event `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
		Specific struct {
			CustomRanges json.RawMessage `json:"custom_ranges"`
			Imports      json.RawMessage `json:"imports"`
			Urgency      json.RawMessage `json:"urgency"` // of Debian
		} `json:"ecosystem_specific"`
		Database struct {
			Informational json.RawMessage `json:"informational"` // of RustSec
		} `json:"database_specific"`
	} `json:"affected"`
	Specific json.RawMessage `json:"database_specific"` // its content depends on the source
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// packageName returns the form used to compare the names. Only those of Maven depend on the
// case: the purls of the other ecosystems lose it.
func packageName(ecosystem, name string) string {
	switch ecosystem {
	case "maven":
		return name
	case "pypi":
		name = pypiSeparators.ReplaceAllString(name, "-")
	}
	return strings.ToLower(name)
}

// parseOSV returns the advisories of a record for one ecosystem, one for each package; none
// if it was withdrawn.
func parseOSV(ecosystem string, b []byte) ([]Record, error) {
	var o osv
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	if o.ID == "" {
		return nil, errors.New("no id")
	}
	if o.Withdrawn != nil {
		return nil, nil
	}
	base := Advisory{ID: o.ID, Aliases: o.Aliases, Summary: short(o.Summary), Published: o.Published, Modified: o.Modified}
	var specific struct {
		Severity string   `json:"severity"`
		CWEs     []string `json:"cwe_ids"`
	}
	if json.Unmarshal(o.Specific, &specific) == nil { // other sources give these names to other things
		base.Severity, base.CWEs = label(specific.Severity), specific.CWEs
	}
	if strings.HasPrefix(o.ID, "MAL-") { // a malicious package
		base.Severity = model.SeverityCritical
	}
	distro := distros[ecosystem] != nil
	if distro && base.Summary == "" {
		base.Summary = short(o.Details)
	}
	byName := map[string]*Advisory{}
	var names []string
	for _, a := range o.Affected {
		name, ok := recordKey(ecosystem, a.Package.Ecosystem, a.Package.Name)
		if !ok {
			continue
		}
		// News about a crate, not a flaw. "unsound" stays: it is a defect in its code.
		if i := string(a.Database.Informational); i == `"unmaintained"` || i == `"notice"` {
			continue
		}
		adv := byName[name]
		if adv == nil {
			c := base
			adv = &c
			byName[name] = adv
			names = append(names, name)
			for _, s := range o.Severity {
				adv.addCVSS(s)
			}
		}
		for _, s := range a.Severity {
			adv.addCVSS(s)
		}
		if distro {
			adv.Severity = distroSeverity(strings.Trim(string(a.Specific.Urgency), `"`), o.Severity)
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" || len(r.Events) == 0 {
				continue
			}
			// The repositories of a distribution can have the same package.
			events := sorted(ecosystem, r.Events)
			if !slices.ContainsFunc(adv.Ranges, func(o []Event) bool { return slices.Equal(o, events) }) {
				adv.Ranges = append(adv.Ranges, events)
			}
		}
		adv.Versions = append(adv.Versions, a.Versions...)
		var imports []model.VulnImport
		if ecosystem == "golang" && json.Unmarshal(a.Specific.Imports, &imports) == nil {
			adv.Imports = append(adv.Imports, slices.DeleteFunc(imports, func(i model.VulnImport) bool { return i.Path == "" })...)
		}
		adv.Unmapped = adv.Unmapped || len(a.Specific.CustomRanges) > 0
	}
	var out []Record
	for _, name := range names {
		adv := byName[name]
		// The lists repeat what the ranges say: only the exceptions are kept.
		adv.Versions = slices.DeleteFunc(adv.Versions, func(v string) bool { hit, _, _ := adv.inRanges(ecosystem, v); return hit })
		all := []Advisory{*adv}
		if distro {
			all = byCVE(*adv, slices.Concat(o.Upstream, o.Aliases))
		}
		for _, a := range all {
			r, err := record(name, a)
			if err != nil {
				return nil, err
			}
			out = append(out, r...)
		}
	}
	return out, nil
}

func record(key string, a Advisory) ([]Record, error) {
	data, err := json.Marshal(a)
	return []Record{{Key: key, Data: data}}, err
}

func short(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "\x00", "")), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

func label(s string) string {
	switch s = strings.ToLower(s); s {
	case "moderate":
		return model.SeverityMedium
	case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow:
		return s
	}
	return ""
}

func (a *Advisory) addCVSS(s osvSeverity) {
	c, err := parseCVSS(s.Score)
	if err == nil && !slices.Contains(a.CVSS, c) {
		a.CVSS = append(slices.Clip(a.CVSS), c)
	}
}

func parseCVSS(vector string) (model.CVSS, error) {
	c := model.CVSS{Vector: vector}
	version, _, _ := strings.Cut(strings.TrimPrefix(vector, "CVSS:"), "/")
	switch version {
	case "3.0":
		v, err := gocvss30.ParseVector(vector)
		if err != nil {
			return c, err
		}
		c.Version, c.Score = version, v.BaseScore()
	case "3.1":
		v, err := gocvss31.ParseVector(vector)
		if err != nil {
			return c, err
		}
		c.Version, c.Score = version, v.BaseScore()
	case "4.0":
		v, err := gocvss40.ParseVector(vector)
		if err != nil {
			return c, err
		}
		c.Version, c.Score = version, v.Score()
	default:
		v, err := gocvss20.ParseVector(vector)
		if err != nil {
			return c, fmt.Errorf("unknown CVSS vector: %w", err)
		}
		c.Version, c.Score = "2.0", v.BaseScore()
	}
	return c, nil
}

// severity of an advisory: what it says, otherwise that of its newest CVSS.
func (a *Advisory) severity() string {
	if a.Severity != "" {
		return a.Severity
	}
	var best model.CVSS
	for _, c := range a.CVSS {
		if c.Version > best.Version {
			best = c
		}
	}
	return best.Severity()
}

func (e Event) version() string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.After != "":
		return e.After
	case e.Fixed != "":
		return e.Fixed
	}
	return e.LastAffected
}

// sorted orders the events, which OSV does not require. An event with a version that cannot
// be compared stays where it is.
func sorted(ecosystem string, events []Event) []Event {
	events = slices.DeleteFunc(slices.Clone(events), func(e Event) bool { return e.version() == "" }) // "limit" is only for git
	slices.SortStableFunc(events, func(a, b Event) int {
		x, y := a.version(), b.version()
		switch {
		case x == y:
			return 0
		case a.Introduced == "0":
			return -1
		case b.Introduced == "0":
			return 1
		}
		c, _ := versions.Compare(ecosystem, repair(ecosystem, x), repair(ecosystem, y))
		return c
	})
	return events
}

// compareBound compares a version with a limit written in an advisory. Some limits are not in the
// form of their ecosystem, but it is clear what they mean.
func compareBound(ecosystem, version, limit string) (int, error) {
	c, err := versions.Compare(ecosystem, version, limit)
	if err != nil {
		if r := repair(ecosystem, limit); r != limit {
			return versions.Compare(ecosystem, version, r)
		}
	}
	return c, err
}

// looseRe is a version like 0.62, 19.03.0 or 9.6.0b1.
var looseRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?([A-Za-z][0-9A-Za-z.-]*))?(\+[0-9A-Za-z.-]+)?$`)

// repair writes the limit of an advisory in the form of its ecosystem, if it is not.
func repair(ecosystem, v string) string {
	if _, err := versions.Compare(ecosystem, v, v); err == nil {
		return v
	}
	switch ecosystem {
	case "pypi":
		return strings.TrimSuffix(v, "-NA") // the NVD writes so that there is no update
	case "golang", "npm", "cargo", "pub", "hex", "swift", "github":
		m := looseRe.FindStringSubmatch(v)
		if m == nil {
			return v
		}
		number := func(s string) string { return cmp.Or(strings.TrimLeft(s, "0"), "0") }
		out := number(m[1]) + "." + number(m[2]) + "." + number(m[3])
		if m[4] != "" {
			out += "-" + m[4]
		}
		return out + m[5]
	}
	return v
}

// inRanges reports whether a version is affected and, if so, the versions that fix it.
func (a *Advisory) inRanges(ecosystem, version string) (hit bool, fixed []string, err error) {
	for _, events := range a.Ranges {
		in, closed, fix := false, false, "" // closed: the version is before the end of its interval
		for _, e := range events {
			c := 1
			if e.Introduced != "0" {
				var cerr error
				if c, cerr = compareBound(ecosystem, version, e.version()); cerr != nil {
					err = cerr
					in = false
					break
				}
			}
			switch {
			case e.Introduced != "" && c >= 0, e.After != "" && c > 0:
				in = true
			case e.Fixed != "" && c >= 0, e.LastAffected != "" && c > 0:
				in = false
			case in && !closed && e.Introduced == "" && e.After == "":
				closed, fix = true, e.Fixed
			}
		}
		if in {
			hit = true
			if fix != "" && !slices.Contains(fixed, fix) {
				fixed = append(fixed, fix)
			}
		}
	}
	return hit, fixed, err
}

// affects reports whether a version is affected and the versions that fix it.
func (a *Advisory) affects(ecosystem, version string) (hit bool, fixed []string, err error) {
	hit, fixed, err = a.inRanges(ecosystem, version)
	if hit {
		return hit, fixed, nil
	}
	for _, v := range a.Versions {
		if v == version {
			return true, nil, nil
		}
		if c, cerr := versions.Compare(ecosystem, v, version); cerr == nil && c == 0 {
			return true, nil, nil
		}
	}
	return false, nil, err
}
