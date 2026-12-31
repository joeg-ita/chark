// Package benchmark measures how well the tools find the cryptography in source code, against a
// reference that somebody else wrote. The rules are in benchmark/README.md.
package benchmark

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/glob"
	"github.com/joeg-ita/chark/internal/output"
)

//go:embed families.yaml
var familiesYAML []byte

type familyRule struct {
	Family  string
	Pattern string
	re      *regexp.Regexp
}

var ignored, families = loadFamilies()

func loadFamilies() (ig, fam []familyRule) {
	var doc struct {
		Ignored  []string
		Families []familyRule
	}
	if err := decode(familiesYAML, &doc); err != nil {
		panic(err)
	}
	for _, p := range doc.Ignored {
		ig = append(ig, familyRule{re: regexp.MustCompile(p)})
	}
	for _, f := range doc.Families {
		f.re = regexp.MustCompile(f.Pattern)
		fam = append(fam, f)
	}
	return ig, fam
}

// Family returns the family of an algorithm by the name that a tool gives it. It is empty if the
// name does not say which one; known is false if the name is not in the list.
func Family(name string) (family string, known bool) {
	n := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(name))
	for _, f := range ignored {
		if f.re.MatchString(n) {
			return "", true
		}
	}
	for _, f := range families {
		if f.re.MatchString(n) {
			return f.Family, true
		}
	}
	return "", false
}

// Project is one that was chosen.
type Project struct {
	ID       string   `yaml:"id"`
	URL      string   `yaml:"url"`
	Commit   string   `yaml:"commit"`
	Language string   `yaml:"language"`
	Group    string   `yaml:"group"`
	Stars    int      `yaml:"stars"`
	Exclude  []string `yaml:"exclude,omitempty"` // more than the directories of outside, before reading
}

// Skipped is a project that was drawn and not taken.
type Skipped struct {
	Name   string `yaml:"name"`
	Reason string `yaml:"reason"`
}

// Selection is benchmark/projects.yaml.
type Selection struct {
	Seed     string    `yaml:"seed"`
	Date     string    `yaml:"date"`
	Projects []Project `yaml:"projects"`
	Skipped  []Skipped `yaml:"skipped,omitempty"`
}

// Change is a correction made after a tool ran.
type Change struct {
	Date   string `yaml:"date"`
	Reason string `yaml:"reason"`
}

// Use is a family of algorithms that a file asks for.
type Use struct {
	File     string  `yaml:"file"`
	Family   string  `yaml:"family"`
	Lines    []int   `yaml:"lines,flow,omitempty"`
	Note     string  `yaml:"note,omitempty"`
	Doubtful string  `yaml:"doubtful,omitempty"` // why; it counts for nobody
	Added    *Change `yaml:"added,omitempty"`
	Removed  *Change `yaml:"removed,omitempty"`
}

// Reference is what is really in a project.
type Reference struct {
	Project     string   `yaml:"project"`
	Author      string   `yaml:"author"`
	Independent bool     `yaml:"independent"` // of the authors of every tool
	Date        string   `yaml:"date"`
	Unread      []string `yaml:"unread"` // the files still to read
	Uses        []Use    `yaml:"uses"`
}

// Finding is an algorithm that a tool reports, with the places "file:line".
type Finding struct {
	Name   string   `yaml:"name"`
	Places []string `yaml:"places,omitempty"`
}

// Statuses of a tool on a project.
const (
	Done        = "done"
	Failed      = "failed"
	Unsupported = "unsupported"
)

// Result is what a tool found in a project.
type Result struct {
	Version   string    `yaml:"version"`
	Command   string    `yaml:"command"`
	Date      string    `yaml:"date"`
	Status    string    `yaml:"status"`
	Reason    string    `yaml:"reason,omitempty"`
	Reference string    `yaml:"reference"` // digest of the reference before any correction
	Findings  []Finding `yaml:"findings,omitempty"`
}

// Dir is the directory of the benchmark.
type Dir string

func (d Dir) reference(id string) string { return filepath.Join(string(d), "reference", id+".yaml") }
func (d Dir) result(tool, id string) string {
	return filepath.Join(string(d), "results", tool, id+".yaml")
}

func decode(b []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func read(file string, out any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := decode(b, out); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

func save(file, comment string, v any) error {
	return output.WriteFile(file, 0o644, func(w io.Writer) error {
		if _, err := io.WriteString(w, comment); err != nil {
			return err
		}
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		return errors.Join(enc.Encode(v), enc.Close())
	})
}

var slug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Selection reads the projects.
func (d Dir) Selection() (s Selection, err error) {
	if err := read(filepath.Join(string(d), "projects.yaml"), &s); err != nil {
		return s, err
	}
	seen := map[string]bool{}
	for _, p := range s.Projects {
		if !slug.MatchString(p.ID) || seen[p.ID] {
			return s, fmt.Errorf("projects.yaml: %q is not an ID, or is there twice", p.ID)
		}
		seen[p.ID] = true
	}
	return s, nil
}

// Project returns one by its ID.
func (d Dir) Project(id string) (Project, error) {
	s, err := d.Selection()
	if err != nil {
		return Project{}, err
	}
	if i := slices.IndexFunc(s.Projects, func(p Project) bool { return p.ID == id }); i >= 0 {
		return s.Projects[i], nil
	}
	return Project{}, fmt.Errorf("no project %q in projects.yaml", id)
}

// extensions of the files to read.
var extensions = []string{".java", ".kt", ".kts", ".scala", ".go", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".cs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
	".m", ".mm", ".php", ".rb", ".rs", ".swift", ".dart", ".ex", ".exs"}

// outside are the directories that do not count, at any level: what is there is not the program.
var outside = []string{"test", "tests", "__tests__", "testdata", "spec", "specs", "fixtures", "example", "examples", "sample", "samples", "demo", "docs", "doc", "benchmark", "benchmarks",
	"vendor", "node_modules", "third_party", "thirdparty", "3rdparty", "external", "deps", "dist", "build", ".git", ".github"}

var testFile = regexp.MustCompile(`(?i:[._-](test|spec)s?\.[a-z]+$|^test_|\.min\.js$)|Tests?\.(java|kt|cs|php|swift|scala)$`)

// InScope tells whether a file is among those to read, by its path.
func (p Project) InScope(file string) bool {
	parts := strings.Split(file, "/")
	if !slices.Contains(extensions, strings.ToLower(path.Ext(file))) || testFile.MatchString(path.Base(file)) || glob.Match(p.Exclude, file) {
		return false
	}
	return !slices.ContainsFunc(parts[:len(parts)-1], func(s string) bool { return slices.Contains(outside, strings.ToLower(s)) })
}

// Sheet writes the reference to fill in, with all the files to read.
func (d Dir) Sheet(id, sources string) (int, error) {
	p, err := d.Project(id)
	if err != nil {
		return 0, err
	}
	if _, err := os.Stat(d.reference(id)); err == nil {
		return 0, fmt.Errorf("%s is already there", d.reference(id))
	}
	r := Reference{Project: id, Unread: []string{}, Uses: []Use{}}
	err = fs.WalkDir(os.DirFS(sources), ".", func(file string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() && p.InScope(file) {
			r.Unread = append(r.Unread, file)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	if len(r.Unread) == 0 {
		return 0, fmt.Errorf("no source file to read in %s", sources)
	}
	return len(r.Unread), save(d.reference(id), "# How to fill it in: benchmark/README.md\n", r)
}

// Reference reads and checks one. Until it is finished it is an error.
func (d Dir) Reference(p Project) (*Reference, error) {
	r := &Reference{}
	if err := read(d.reference(p.ID), r); err != nil {
		return nil, err
	}
	if err := r.check(p); err != nil {
		return nil, fmt.Errorf("%s: %w", d.reference(p.ID), err)
	}
	return r, nil
}

func isDate(s string) bool { _, err := time.Parse(time.DateOnly, s); return err == nil }

func (r *Reference) check(p Project) error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if r.Project != p.ID {
		bad("project is %q", r.Project)
	}
	if r.Author == "" || !isDate(r.Date) {
		bad("author and date are required")
	}
	if n := len(r.Unread); n > 0 {
		bad("%d files are still to read", n)
	}
	seen := map[unit]bool{}
	for _, u := range r.Uses {
		k := unit{u.File, u.Family}
		if !slices.ContainsFunc(families, func(f familyRule) bool { return f.Family == u.Family }) {
			bad("%s: unknown family %q", u.File, u.Family)
		}
		if !p.InScope(u.File) {
			bad("%s is not among the files to read", u.File)
		}
		if seen[k] {
			bad("%s, %s is there twice", u.File, u.Family)
		}
		seen[k] = true
		for _, c := range []*Change{u.Added, u.Removed} {
			if c != nil && (!isDate(c.Date) || c.Reason == "") {
				bad("%s, %s: a correction needs a date and a reason", u.File, u.Family)
			}
		}
		if u.Added != nil && u.Removed != nil {
			bad("%s, %s: added and removed: delete it", u.File, u.Family)
		}
	}
	return errors.Join(errs...)
}

// digest identifies the reference as it was before the corrections: a result has it, so that
// one that changes silently after the tools ran is noticed.
func (r *Reference) digest() string {
	var lines []string
	for _, u := range r.Uses {
		if u.Added == nil {
			lines = append(lines, fmt.Sprintf("%s\t%s\t%t\n", u.File, u.Family, u.Doubtful != ""))
		}
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:])
}
