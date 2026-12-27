package vulndb

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

// No database has the packages of Conan and vcpkg. The NVD has the libraries, with names of
// its own: products.yaml says which is which, and only those are looked for.

// nativeEcosystems are those checked with the NVD.
var nativeEcosystems = []string{"conan", "vcpkg"}

const (
	// The records of the products in the feeds of the NVD have this before the name.
	productKey = "product:"
	// coverageKey is the record with the products that were looked for when a feed was loaded.
	coverageKey = "products"
	// productsFormat changes when what is taken from the NVD does.
	productsFormat = "1"
)

//go:embed products.yaml
var productsYAML []byte

type product struct {
	Packages []string `yaml:"packages"`
	CPE      []string `yaml:"cpe"`
	Called   []string `yaml:"called"`
	Prefix   string   `yaml:"prefix"`
}

// name of a product in the records.
func (p *product) name() string { return p.Packages[0] }

type productList struct {
	byPackage map[string]*product
	byCPE     map[string]*product
	byCall    map[string]*product
	calls     *regexp.Regexp    // in the text of a CVE: the first group is the call
	entries   map[string]string // digest of each entry, by name
}

// coverage says what was looked for in a feed, which may be older than this program.
type coverage struct {
	Feed     string            `json:"feed"`
	Products map[string]string `json:"products"`
}

var products = sync.OnceValue(func() *productList {
	l, err := readProducts(productsYAML)
	if err != nil {
		panic(err) // the file is in the program, and the tests read it
	}
	return l
})

func readProducts(b []byte) (*productList, error) {
	var doc struct {
		Products []*product `yaml:"products"`
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&doc); err != nil {
		return nil, fmt.Errorf("products.yaml: %w", err)
	}
	l := &productList{byPackage: map[string]*product{}, byCPE: map[string]*product{}, byCall: map[string]*product{}, entries: map[string]string{}}
	for _, p := range doc.Products {
		if len(p.Packages) == 0 || len(p.CPE) == 0 {
			return nil, fmt.Errorf("products.yaml: an entry without packages or cpe: %+v", *p)
		}
		if len(p.Called) == 0 {
			p.Called = p.Packages[:1]
		}
		for _, n := range p.Packages {
			if l.byPackage[n] != nil {
				return nil, fmt.Errorf("products.yaml: the package %s is there twice", n)
			}
			l.byPackage[n] = p
		}
		for _, c := range p.CPE {
			if l.byCPE[c] != nil {
				return nil, fmt.Errorf("products.yaml: %s is there twice", c)
			}
			l.byCPE[c] = p
		}
		for _, c := range p.Called {
			l.byCall[c] = p
		}
		sum := sha256.Sum256(fmt.Appendf(nil, "%s %q", productsFormat, *p))
		l.entries[p.name()] = hex.EncodeToString(sum[:6])
	}
	calls := slices.SortedFunc(maps.Keys(l.byCall), func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for i := range calls {
		calls[i] = regexp.QuoteMeta(calls[i])
	}
	var err error
	l.calls, err = regexp.Compile(`(?:^|[^\w-])(` + strings.Join(calls, "|") + `)(?:[^\w-]|$)`)
	return l, err
}

// about returns the products that a text names as its subject: near the beginning, or after
// "in". Many others are only mentioned, by the programs that use them.
func (l *productList) about(text string) []*product {
	const near = 45
	var out []*product
	for from := 0; from < len(text); {
		m := l.calls.FindStringSubmatchIndex(text[from:])
		if m == nil {
			break
		}
		start, end := from+m[2], from+m[3]
		before := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(text[:start], "Apache "), "GNOME "), "GNU "), "the ")
		if p := l.byCall[text[from+m[2]:end]]; (start < near || strings.HasSuffix(before, " in ")) && !slices.Contains(out, p) {
			out = append(out, p)
		}
		from = end
	}
	return out
}

type cpeMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding"`
	StartExcluding string `json:"versionStartExcluding"`
	EndIncluding   string `json:"versionEndIncluding"`
	EndExcluding   string `json:"versionEndExcluding"`
}

// otherLanguages are the values of target_sw that make it another package with the same name.
var otherLanguages = []string{"node.js", "go", "golang", "rust", "ruby", "python", "php", "perl", "java", ".net", "swift", "android", "iphone_os"}

// splitCPE divides the fields of cpe:2.3:part:vendor:product:version:update:edition:language:
// sw_edition:target_sw:…, in which a colon can be escaped.
func splitCPE(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ':':
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// add puts in the advisory the versions of a match; false if they are not known.
func (m *cpeMatch) add(a *Advisory, p *product, version, update string) bool {
	clean := func(v string) string { return strings.TrimPrefix(strings.ReplaceAll(v, `\`, ""), p.Prefix) }
	valid := func(v string) bool { _, err := versions.Compare(nativeEcosystems[0], v, v); return err == nil }
	switch version {
	case "-":
		return false
	case "*":
		events := []Event{{Introduced: "0"}}
		switch {
		case m.StartIncluding != "":
			events[0] = Event{Introduced: clean(m.StartIncluding)}
		case m.StartExcluding != "":
			events[0] = Event{After: clean(m.StartExcluding)}
		}
		switch {
		case m.EndExcluding != "":
			events = append(events, Event{Fixed: clean(m.EndExcluding)})
		case m.EndIncluding != "":
			events = append(events, Event{LastAffected: clean(m.EndIncluding)})
		}
		if slices.ContainsFunc(events, func(e Event) bool { return !valid(e.version()) }) {
			return false
		}
		if !slices.ContainsFunc(a.Ranges, func(r []Event) bool { return slices.Equal(r, events) }) {
			a.Ranges = append(a.Ranges, events)
		}
		return true
	}
	v := clean(version)
	if update != "*" && update != "-" {
		if len(update) > 1 || isDigit(update[0]) {
			v += "-"
		}
		v += clean(update)
	}
	if !valid(v) {
		return false
	}
	if !slices.Contains(a.Versions, v) {
		a.Versions = append(a.Versions, v)
	}
	return true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// products returns what the CVE says about the products of the list, by name.
func (n *nvdCVE) products() map[string]*Advisory {
	c := &n.CVE
	if c.Status == "Rejected" {
		return nil
	}
	l := products()
	text := ""
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			text = short(d.Value)
			break
		}
	}
	out := map[string]*Advisory{}
	get := func(p *product) *Advisory {
		a := out[p.name()]
		if a == nil {
			// Without severity: complete takes it from the same source, and says so.
			a = &Advisory{ID: c.ID, Summary: text}
			if t, err := time.Parse("2006-01-02T15:04:05.999", c.Published); err == nil {
				a.Published = &t
			}
			out[p.name()] = a
		}
		return a
	}
	for _, conf := range c.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.Matches {
				f := splitCPE(m.Criteria)
				if !m.Vulnerable || len(f) != 13 || f[2] == "h" || slices.Contains(otherLanguages, f[10]) {
					continue
				}
				if p := l.byCPE[f[3]+":"+f[4]]; p != nil {
					m.add(get(p), p, f[5], f[6])
				}
			}
		}
	}
	if len(c.Configurations) == 0 {
		for _, p := range l.about(text) {
			get(p)
		}
	}
	for _, a := range out {
		a.Pending = len(a.Ranges)+len(a.Versions) == 0
	}
	return out
}

// coverages returns what was looked for in each feed of the NVD.
func coverages(ctx context.Context, db Data) (map[string]map[string]string, error) {
	records, err := db.Advisories(ctx, NVD, []string{coverageKey})
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for _, r := range records {
		var c coverage
		if err := json.Unmarshal(r.Data, &c); err != nil {
			return nil, err
		}
		out[c.Feed] = c.Products
	}
	return out, nil
}

// native finds the vulnerabilities of the C and C++ packages, and those that could not be
// checked.
func (m *Matcher) native(ctx context.Context, s *model.Scan, byEcosystem map[string]map[string]*pkg) (hits []*hit, unchecked []string, err error) {
	if !slices.ContainsFunc(nativeEcosystems, func(e string) bool { return len(byEcosystem[e]) > 0 }) {
		return nil, nil, nil
	}
	loaded, err := coverages(ctx, m.DB)
	if err != nil {
		return nil, nil, err
	}
	now := m.Now()
	if m.AsOf != nil {
		now = *m.AsOf
	}
	// Every year must be there. In January the NVD may not have published the new one yet.
	covers := func(p *product) bool {
		for y := firstNVD; y <= now.UTC().Year(); y++ {
			c, ok := loaded[fmt.Sprint(NVD, "-", y)]
			if !ok && y == now.UTC().Year() && now.UTC().Month() == time.January {
				continue
			}
			if c[p.name()] != products().entries[p.name()] {
				return false
			}
		}
		return true
	}
	scope := map[string]string{}
	for _, c := range s.Components {
		scope[c.ID] = c.Scope
	}
	for _, eco := range nativeEcosystems {
		pkgs := map[string]*pkg{}
		var unknown, missing []string // the packages not in the list, and those not in the data
		gap := false
		for _, k := range slices.Sorted(maps.Keys(byEcosystem[eco])) {
			p := byEcosystem[eco][k]
			prod := products().byPackage[p.name]
			switch {
			case prod == nil:
				unknown = append(unknown, p.name+" "+p.version)
			case !covers(prod):
				missing = append(missing, p.name+" "+p.version)
			default:
				q := *p
				q.name = productKey + prod.name()
				q.label = p.name
				pkgs[k] = &q
				continue
			}
			// The tools of the build are not in the product.
			gap = gap || slices.ContainsFunc(p.components, func(id string) bool { return scope[id] != model.ScopeExcluded })
		}
		if gap {
			unchecked = append(unchecked, eco)
		}
		if len(unknown) > 0 {
			s.Warn("vulndb", "", "chark does not know the names in the NVD of these packages of "+eco+", which were not checked: "+strings.Join(unknown, ", "))
		}
		if len(missing) > 0 {
			s.Warn("vulndb", "", "the server has not all the data of the NVD for these packages of "+eco+", which were not checked: "+strings.Join(missing, ", "))
		}
		found, err := m.advisories(ctx, s, NVD, eco, pkgs)
		if err != nil {
			return nil, nil, err
		}
		hits = append(hits, found...)
	}
	return hits, unchecked, nil
}

// pending warns about the vulnerabilities whose affected versions are not known.
func pending(s *model.Scan, p *pkg, about []*Advisory) {
	const shown = 5
	var ids []string
	for _, a := range about {
		if a.Pending {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(b, a)) }) // the newest first, nearly
	slices.SortStableFunc(ids, func(a, b string) int { return strings.Compare(year(b), year(a)) })
	more := ""
	if n := len(ids) - shown; n > 0 {
		ids, more = ids[:shown], fmt.Sprintf(" and %d more", n)
	}
	s.Warn("vulndb", "", fmt.Sprintf("%s %s was not compared with these CVEs that may be about it, because the NVD does not say the affected versions: %s%s", p.shown(), p.version, strings.Join(ids, ", "), more))
}

func year(cve string) string {
	_, y, _ := strings.Cut(cve, "-")
	y, _, _ = strings.Cut(y, "-")
	return y
}
