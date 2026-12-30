package simulate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// flaw affects the versions of a component from one to another, "" for ever.
type flaw struct{ id, severity, name, from, fixed string }

// data is a matcher over some flaws, and counts how many times it is asked.
func data(asked *int, flaws ...flaw) Matcher {
	return func(_ context.Context, s *model.Scan) error {
		*asked++
		s.Vulnerabilities, s.Metadata.VulnDB = nil, &model.VulnDB{}
		for _, f := range flaws {
			v := &model.Vulnerability{ID: f.id, Severity: f.severity}
			for _, c := range s.Components {
				if c.Name != f.name || c.Version == "" {
					continue
				}
				if n, err := versions.Compare(c.Ecosystem, c.Version, f.from); err != nil || n < 0 {
					continue
				}
				a := model.Affected{Component: c.ID}
				if f.fixed != "" {
					if n, _ := versions.Compare(c.Ecosystem, c.Version, f.fixed); n >= 0 {
						continue
					}
					a.Fixed = []string{f.fixed}
				}
				v.Affects = append(v.Affects, a)
			}
			if v.Affects != nil {
				s.Vulnerabilities = append(s.Vulnerabilities, v)
			}
		}
		return nil
	}
}

func comp(id, ecosystem, name, version string) *model.Component {
	return &model.Component{ID: id, Type: model.TypeLibrary, Ecosystem: ecosystem, Name: name, Version: version, PURL: "pkg:" + ecosystem + "/" + name + "@" + version, Locations: []string{id + ".lock"}}
}

func scan(cs ...*model.Component) *model.Scan {
	s := model.New()
	s.Metadata.Target.Root, s.Metadata.StartedAt = "root", time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	s.Components = append([]*model.Component{{ID: "root", Name: "app", Locations: []string{"."}}}, cs...)
	return s
}

// clone is another copy, as read from the database.
func clone(s *model.Scan) *model.Scan {
	out := model.New()
	out.Metadata, out.Relationships, out.CryptoAssets = s.Metadata, s.Relationships, s.CryptoAssets
	for _, c := range s.Components {
		x := *c
		out.Components = append(out.Components, &x)
	}
	return out
}

func simulated(t *testing.T, s *model.Scan, req api.SimulationRequest, match Matcher) *api.Simulation {
	t.Helper()
	after := clone(s)
	look := func(s *model.Scan) {
		if err := match(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		s.PQC = pqc.Assess(s, pqc.Builtin())
	}
	look(s)
	p, err := Make(context.Background(), s, req, match)
	if err != nil {
		t.Fatal(err)
	}
	p.Apply(after)
	look(after)
	return p.Result(s, after)
}

func to(r *api.Simulation) (out []string) {
	for _, u := range r.Upgrades {
		out = append(out, u.Component+" "+u.From+" > "+u.To)
	}
	return out
}

var both = []string{ForVulnerabilities, ForPQC}

func TestSuggest(t *testing.T) {
	var asked int
	shaded, os, dev := comp("shaded", "npm", "a", "1.0.0"), comp("os", "deb", "openssl", "3.0.1"), comp("dev", "npm", "tool", "1.0.0")
	shaded.Properties = map[string]string{embedded: "shaded"}
	dev.Scope = model.ScopeExcluded
	own := comp("own", "npm", "mine", "1.0.0")
	own.Type, own.Identified.Method = model.TypeApplication, model.IDManifest
	s := scan(comp("a", "npm", "a", "1.0.0"), comp("a2", "npm", "a", "1.0.0"), shaded, os, dev, own, comp("b", "npm", "b", "1.0.0"), comp("c", "npm", "c", "1.0.0"), comp("d", "npm", "d", "0.1.0"), comp("g", "golang", "example.org/g", "v1.0.0"), comp("ok", "npm", "ok", "1.0.0"))
	s.Relationships = []model.Relationship{{From: "b", To: "shaded", Type: model.RelContains}}
	r := simulated(t, s, api.SimulationRequest{Suggest: both}, data(&asked,
		flaw{"V-1", "critical", "a", "0.0.0", "1.1.0"},
		flaw{"V-2", "high", "a", "1.1.0", "1.2.0"},                                           // the first version that solves V-1 has another
		flaw{"V-3", "low", "a", "2.0.0", ""},                                                 // and the latest one too
		flaw{"V-4", "medium", "b", "0.0.0", ""},                                              // no solution
		flaw{"V-5", "critical", "c", "0.0.0", "2.0.0-rc1"},                                   // the preview is all there is
		flaw{"V-6", "critical", "d", "0.0.0", "0.2.0"}, flaw{"V-7", "low", "d", "0.0.0", ""}, // only in part
		flaw{"V-8", "high", "example.org/g", "0.0.0", "1.0.1"},
		flaw{"V-9", "high", "openssl", "0", "3.0.2"}, flaw{"V-10", "high", "tool", "0.0.0", "2.0.0"}, flaw{"V-11", "high", "mine", "0.0.0", "2.0.0"}))
	want := []string{"example.org/g v1.0.0 > v1.0.1", "a 1.0.0 > 1.2.0", "c 1.0.0 > 2.0.0-rc1", "d 0.1.0 > 0.2.0"}
	if got := to(r); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if u := r.Upgrades[1]; u.Places != 2 || u.Resolves != 1 || u.Introduces != 0 || u.Major || !u.Suggested {
		t.Errorf("%+v", u)
	}
	if !r.Upgrades[2].Major || !r.Upgrades[3].Major {
		t.Errorf("major: %+v", r.Upgrades)
	}
	left := map[string]string{}
	for _, l := range r.Left {
		left[l.Component+" "+strings.Join(l.Vulnerabilities, ",")] = l.Reason
	}
	if len(left) != 3 || !strings.Contains(left["a V-1"], "a copy inside b 1.0.0") || !strings.Contains(left["b V-4"], "no version") || !strings.Contains(left["d V-7"], "0.2.0 has these") {
		t.Errorf("%q", left)
	}
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "1 packages of the operating system") || !strings.Contains(notes, "not simulated") {
		t.Errorf("%s", notes)
	}
	if asked > 2+rounds {
		t.Errorf("%d questions to the database", asked)
	}
	// Only what matters.
	r = simulated(t, s, api.SimulationRequest{Suggest: both, Severity: "critical"}, data(&asked, flaw{"V-1", "critical", "a", "0.0.0", "1.1.0"}, flaw{"V-2", "high", "a", "1.1.0", "1.2.0"}, flaw{"V-4", "medium", "b", "0.0.0", "3.0.0"}))
	if got := to(r); !slices.Equal(got, []string{"a 1.0.0 > 1.1.0"}) || r.Upgrades[0].Introduces != 1 {
		t.Errorf("%+v", r.Upgrades)
	}
}

// What is known not to matter for the version there is does not matter for the next one.
func TestSuggestDismissed(t *testing.T) {
	var asked int
	flaws := data(&asked, flaw{"V-1", "high", "a", "0.0.0", "1.1.0"}, flaw{"V-2", "high", "a", "0.0.0", "3.0.0"})
	match := func(ctx context.Context, s *model.Scan) error {
		err := flaws(ctx, s)
		for _, v := range s.Vulnerabilities {
			for i := range v.Affects {
				if v.ID == "V-2" && v.Affects[i].Component == "a" {
					v.Affects[i].Assessment = &model.Assessment{Status: model.StatusNotAffected}
				}
			}
		}
		return err
	}
	if got := to(simulated(t, scan(comp("a", "npm", "a", "1.0.0")), api.SimulationRequest{Suggest: both}, match)); !slices.Equal(got, []string{"a 1.0.0 > 1.1.0"}) {
		t.Errorf("%q", got)
	}
}

func TestRequested(t *testing.T) {
	var asked int
	match := data(&asked, flaw{"V-1", "high", "a", "0.0.0", "2.0.0"}, flaw{"V-2", "low", "a", "2.0.0", ""})
	other := comp("m", "maven", "a", "1")
	other.Group = "g"
	shaded := comp("s", "npm", "only", "1.0.0")
	shaded.Properties = map[string]string{embedded: "relocated"}
	s := scan(comp("a", "npm", "a", "1.0.0"), comp("b", "npm", "a", "1.5.0"), comp("c", "npm", "a", "3.0.0"), other, shaded)
	r := simulated(t, s, api.SimulationRequest{Upgrades: []api.Upgrade{{Ecosystem: "npm", Component: "A", Version: "2.0.0"}, {Component: "g:a", Version: "2"}}}, match)
	if got := to(r); !slices.Equal(got, []string{"a 1.0.0 > 2.0.0", "a 1.5.0 > 2.0.0", "g:a 1 > 2"}) {
		t.Errorf("%q", got)
	}
	if u := r.Upgrades[0]; u.Resolves != 1 || u.Introduces != 1 || u.Suggested || !u.Major || r.Left == nil || len(r.Left) != 0 {
		t.Errorf("%+v", u)
	}
	// The new version is where the old one was, so its package URL is too.
	p, err := Make(context.Background(), s, api.SimulationRequest{Upgrades: []api.Upgrade{{Ecosystem: "npm", Component: "a", From: "1.5.0", Version: "2.0.0"}}}, nil)
	if err != nil || len(p.Upgrades) != 1 {
		t.Fatalf("%+v, %v", p, err)
	}
	after := clone(s)
	p.Apply(after)
	if c := after.Component("b"); c.PURL != "pkg:npm/a@2.0.0" || s.Component("b").Version != "1.5.0" {
		t.Errorf("%+v", c)
	}

	for want, us := range map[string][]api.Upgrade{
		"are needed":                    {{Component: "a"}},
		"no component \"x\"":            {{Component: "x", Version: "1"}},
		"is both":                       {{Component: "a", Version: "2.0.0"}},
		"already at 3.0.0":              {{Ecosystem: "npm", Component: "a", Version: "1.0.0"}},
		"not a semantic version":        {{Ecosystem: "npm", Component: "a", Version: "new"}},
		"there twice":                   {{Ecosystem: "npm", Component: "a", Version: "2.0.0"}, {Ecosystem: "npm", Component: "a", Version: "3.0.0"}},
		"is a copy inside another file": {{Component: "only", Version: "2.0.0"}},
	} {
		if _, err := Make(context.Background(), s, api.SimulationRequest{Upgrades: us}, nil); !errors.Is(err, ErrRequest) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
	broken := errors.New("no database")
	s.Vulnerabilities = []*model.Vulnerability{{ID: "V", Severity: "high", Affects: []model.Affected{{Component: "a", Fixed: []string{"9.0.0"}}}}}
	if _, err := Make(context.Background(), s, api.SimulationRequest{Suggest: both}, func(context.Context, *model.Scan) error { return broken }); !errors.Is(err, broken) {
		t.Errorf("%v", err)
	}
}

func TestPQC(t *testing.T) {
	asset := func(name string, e ...model.Evidence) *model.CryptoAsset {
		a, ok := kb.Find(name)
		if !ok {
			t.Fatal(name)
		}
		return a.Asset(e...)
	}
	key := asset("RSA-2048", model.Evidence{Location: "py/a.py", Library: "crypt"})
	sign := asset("ECDSA-P-256-SHA-256", model.Evidence{Location: "py/a.py", Library: "jwt"}, model.Evidence{Location: "go/a.py"}, model.Evidence{Location: "web/a.js", Library: "forge"})
	md5 := asset("MD5", model.Evidence{Location: "py/a.py"})
	crypt, jwt, forge, noble := comp("crypt", "pypi", "cryptography", "41.0.0"), comp("jwt", "pypi", "pyjwt", "2.8.0"), comp("forge", "npm", "node-forge", "1.3.1"), comp("noble", "npm", "@noble/curves", "1.0.0")
	crypt.Locations, jwt.Locations, forge.Locations, noble.Locations = []string{"py/poetry.lock"}, []string{"py/poetry.lock"}, []string{"web/yarn.lock"}, []string{"web/yarn.lock"}
	s := scan(crypt, jwt, forge, noble)
	s.Metadata.Modules = []string{"go", "py", "web"}
	s.CryptoAssets = []*model.CryptoAsset{key, sign, md5}
	for _, a := range s.CryptoAssets {
		s.Relationships = append(s.Relationships, model.Relationship{From: "root", To: a.ID, Type: model.RelUses})
	}
	states := func(r *api.Simulation) map[string]string {
		out := map[string]string{}
		for _, x := range r.PQC {
			out[x.Module+" "+x.Kind] = x.State + " " + strings.Join(x.With, ", ")
		}
		return out
	}
	var asked int
	none := data(&asked)
	r := simulated(t, s, api.SimulationRequest{Suggest: []string{ForVulnerabilities}}, none)
	if got := states(r); len(got) != 4 || !strings.HasPrefix(got["py public-key"], "upgradable cryptography 4") || got["web signature"] != "blocked " || got["go signature"] != "blocked " || len(r.Upgrades) != 0 {
		t.Errorf("before: %q %+v", got, r.Upgrades)
	}
	r = simulated(t, s, api.SimulationRequest{Suggest: []string{ForPQC}}, none)
	if len(r.Upgrades) != 1 || r.Upgrades[0].Component != "cryptography" || r.Upgrades[0].Enables != 2 {
		t.Fatalf("%+v", r.Upgrades)
	}
	best := r.Upgrades[0].To
	if got := states(r); got["py public-key"] != "enabled cryptography "+best || got["py signature"] != "enabled cryptography "+best || got["web signature"] != "blocked " {
		t.Errorf("after: %q", got)
	}
	// A version with a vulnerability is not suggested, if there is a better one.
	r = simulated(t, s, api.SimulationRequest{Suggest: []string{ForPQC}}, data(&asked, flaw{"V", "high", "cryptography", best, "99.0"}))
	if got := to(r); !slices.Equal(got, []string{"cryptography 41.0.0 > 99.0"}) {
		t.Errorf("%q", got)
	}
	// Once it is there, nothing is left to upgrade.
	crypt.Version, crypt.PURL = "99.0", "pkg:pypi/cryptography@99.0"
	r = simulated(t, s, api.SimulationRequest{Suggest: both}, none)
	if got := states(r); got["py signature"] != "ready cryptography 99.0" || len(r.Upgrades) != 0 {
		t.Errorf("ready: %q %+v", got, r.Upgrades)
	}
}

func TestMajor(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{{"1.2.3", "1.9", true}, {"1.2", "2.0", false}, {"0.1.0", "0.2.0", false}, {"v1.0.0", "v1.1.0", true}, {"1", "1.4", true}, {"x", "y", false}} {
		if (major(c.a) == major(c.b)) != c.same {
			t.Errorf("%s %s", c.a, c.b)
		}
	}
	for v, want := range map[string]bool{"2.0.0-rc1": true, "3.0b2": true, "1.0-SNAPSHOT": true, "1.0.0": false, "32.1.3-jre": false, "5.0.0.RELEASE": false, "1.0.0-M2": true, "4.2.dev1": true} {
		if preview.MatchString(v) != want {
			t.Errorf("preview %s", v)
		}
	}
}
