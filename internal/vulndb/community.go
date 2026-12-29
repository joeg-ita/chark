package vulndb

import (
	"archive/zip"
	"cmp"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

// Databases kept by a community, with advisories that OSV does not have.
const (
	FriendsOfPHP = "friendsofphp"
	RubySec      = "rubysec"
)

// community has, for an ecosystem, the feed that completes OSV.
var community = map[string]string{"composer": FriendsOfPHP, "gem": RubySec}

// communityParser returns the function that reads a file of a feed; a file that is not an
// advisory has no records.
func communityParser(feed string) func(name string, b []byte) ([]Record, error) {
	if feed == FriendsOfPHP {
		return parseFriendsOfPHP
	}
	return parseRubySec
}

// isAdvisory selects the files of the archive of a repository of GitHub, which has everything
// in a directory with the name of the branch.
func isAdvisory(feed string, f *zip.File) bool {
	parts := strings.Split(f.Name, "/")
	if feed == FriendsOfPHP { // <branch>/<vendor>/<package>/<name>.yaml
		return len(parts) == 4 && !strings.HasPrefix(parts[1], ".") && path.Ext(f.Name) == ".yaml"
	}
	return len(parts) == 4 && parts[1] == "gems" && path.Ext(f.Name) == ".yml" // rubies/ is about the interpreters
}

var (
	cveRe  = regexp.MustCompile(`^(?:CVE-)?(\d{4}-\d{4,})$`)
	ghsaRe = regexp.MustCompile(`^(?:GHSA-)?([0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})$`)
)

// identify gives to an advisory its names: the CVE, that of GitHub, or that of the feed.
func (a *Advisory) identify(cve, ghsa, own string) {
	var all []string
	if m := cveRe.FindStringSubmatch(strings.TrimSpace(cve)); m != nil {
		all = append(all, "CVE-"+m[1])
	}
	if m := ghsaRe.FindStringSubmatch(strings.TrimSpace(ghsa)); m != nil {
		all = append(all, "GHSA-"+m[1])
	}
	if len(all) == 0 {
		all = []string{own}
	}
	a.ID, a.Aliases = all[0], all[1:]
}

// boundRe is a limit of a range: an operator and a version.
var boundRe = regexp.MustCompile(`^(~>|>=|<=|!=|==|=|>|<)?\s*v?([0-9][0-9A-Za-z.+_-]*)$`)

func bound(s string) (op, version string, err error) {
	m := boundRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", "", fmt.Errorf("%q is not a range of versions", s)
	}
	return cmp.Or(m[1], "="), m[2], nil
}

// parseFriendsOfPHP reads an advisory of https://github.com/FriendsOfPHP/security-advisories.
func parseFriendsOfPHP(name string, b []byte) ([]Record, error) {
	var doc struct {
		Title     string `yaml:"title"`
		Link      string `yaml:"link"`
		CVE       string `yaml:"cve"`
		GHSA      string `yaml:"ghsa"`
		Reference string `yaml:"reference"`
		Branches  map[string]struct {
			Time     string   `yaml:"time"`
			Versions []string `yaml:"versions"`
		} `yaml:"branches"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	pkg, ok := strings.CutPrefix(doc.Reference, "composer://")
	if !ok || len(doc.Branches) == 0 {
		return nil, errors.New("no package, or no versions")
	}
	a := Advisory{Summary: short(doc.Title), URL: link(doc.Link)}
	a.identify(doc.CVE, doc.GHSA, FriendsOfPHP+":"+strings.TrimSuffix(strings.Join(strings.Split(name, "/")[1:], "/"), ".yaml"))
	for _, branch := range doc.Branches {
		events := []Event{{Introduced: "0"}}
		var end *Event
		for _, v := range branch.Versions {
			op, version, err := bound(v)
			if err != nil {
				return nil, err
			}
			switch op {
			case ">=":
				events[0] = Event{Introduced: version}
			case ">":
				events[0] = Event{After: version}
			case "<":
				end = &Event{Fixed: version}
			case "<=":
				end = &Event{LastAffected: version}
			case "=", "==":
				events[0], end = Event{Introduced: version}, &Event{LastAffected: version}
			default:
				return nil, fmt.Errorf("unexpected operator in %q", v)
			}
		}
		if end != nil {
			events = append(events, *end)
		}
		a.Ranges = append(a.Ranges, events)
		for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02"} {
			if t, err := time.Parse(layout, branch.Time); err == nil && (a.Published == nil || t.Before(*a.Published)) {
				a.Published = &t
			}
		}
	}
	sortRanges(a.Ranges)
	return record(packageName("composer", pkg), a)
}

// parseRubySec reads an advisory of https://github.com/rubysec/ruby-advisory-db, which has the
// versions that are not affected: the others are.
func parseRubySec(name string, b []byte) ([]Record, error) {
	var doc struct {
		Gem        string   `yaml:"gem"`
		Platform   string   `yaml:"platform"`
		CVE        string   `yaml:"cve"`
		GHSA       string   `yaml:"ghsa"`
		URL        string   `yaml:"url"`
		Title      string   `yaml:"title"`
		Date       string   `yaml:"date"`
		V2         float64  `yaml:"cvss_v2"`
		V3         float64  `yaml:"cvss_v3"`
		V4         float64  `yaml:"cvss_v4"`
		Unaffected []string `yaml:"unaffected_versions"`
		Patched    []string `yaml:"patched_versions"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Gem == "" {
		return nil, errors.New("no gem")
	}
	if doc.Platform != "" && doc.Platform != "ruby" {
		return nil, nil // only of the gems for a platform, that the name does not tell
	}
	a := Advisory{Summary: short(doc.Title), URL: link(doc.URL)}
	a.identify(doc.CVE, doc.GHSA, RubySec+":"+doc.Gem+"/"+strings.TrimSuffix(path.Base(name), ".yml"))
	if t, err := time.Parse("2006-01-02", doc.Date); err == nil {
		a.Published = &t
	}
	for _, score := range []float64{doc.V4, doc.V3, doc.V2} {
		if score > 0 {
			a.Severity = model.CVSS{Score: math.Min(score, 10)}.Severity()
			break
		}
	}
	var err error
	if a.Ranges, err = complement(slices.Concat(doc.Unaffected, doc.Patched)); err != nil {
		return nil, err
	}
	return record(packageName("gem", doc.Gem), a)
}

// span is an interval of versions; "" is without a limit.
type span struct {
	from, to         string
	fromOpen, toOpen bool // the limit itself is out
}

func gem(a, b string) int { c, _ := versions.Compare("gem", a, b); return c }

// complement returns the versions of a gem that satisfy none of the requirements.
func complement(requirements []string) ([][]Event, error) {
	var good []span
	for _, r := range requirements {
		s := span{}
		for _, part := range strings.Split(r, ",") {
			op, v, err := bound(part)
			if err != nil {
				return nil, err
			}
			if _, err := versions.Compare("gem", v, v); err != nil {
				return nil, err
			}
			switch op {
			case ">=", ">", "~>", "=", "==":
				if s.from == "" || gem(v, s.from) > 0 {
					s.from, s.fromOpen = v, op == ">"
				}
			}
			switch op {
			case "~>":
				v = pessimistic(v)
				if s.to == "" || gem(v, s.to) < 0 {
					s.to, s.toOpen = v, true
				}
			case "<", "<=", "=", "==":
				if s.to == "" || gem(v, s.to) < 0 {
					s.to, s.toOpen = v, op == "<"
				}
			case "!=":
				return nil, fmt.Errorf("unexpected operator in %q", part)
			}
		}
		good = append(good, s)
	}
	slices.SortFunc(good, func(a, b span) int {
		switch {
		case a.from == b.from:
			return 0
		case a.from == "":
			return -1
		case b.from == "":
			return 1
		}
		return gem(a.from, b.from)
	})
	var out [][]Event
	next := Event{Introduced: "0"} // where the affected versions start
	for _, s := range good {
		if s.from != "" && (next.Introduced == "0" || gem(s.from, next.version()) > 0) {
			end := Event{Fixed: s.from}
			if s.fromOpen {
				end = Event{LastAffected: s.from}
			}
			out = append(out, []Event{next, end})
		}
		if s.to == "" {
			return out, nil
		}
		if next.Introduced == "0" || gem(s.to, next.version()) > 0 {
			next = Event{After: s.to}
			if s.toOpen {
				next = Event{Introduced: s.to}
			}
		}
	}
	return append(out, []Event{next}), nil
}

// pessimistic returns the first version that "~> v" does not accept: for 5.1.6 it is 5.2,
// with its previews.
func pessimistic(v string) string {
	parts := strings.Split(v, ".")
	if i := slices.IndexFunc(parts, func(p string) bool { _, err := strconv.Atoi(p); return err != nil }); i > 0 {
		parts = parts[:i] // a preview
	}
	if len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	n, _ := strconv.Atoi(parts[len(parts)-1])
	parts = append(slices.Clone(parts[:len(parts)-1]), strconv.Itoa(n+1), "a")
	return strings.Join(parts, ".")
}

func sortRanges(ranges [][]Event) {
	slices.SortFunc(ranges, func(a, b []Event) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
}

func link(s string) string {
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		return s
	}
	return ""
}
