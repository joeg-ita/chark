package benchmark

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// unit is what is counted: a file that asks for a family of algorithms, however many times.
type unit struct{ file, family string }

func (u unit) String() string { return u.file + " " + u.family }

// Count compares a tool with a reference.
type Count struct{ Right, Wrong, Missed int }

func (c *Count) add(o Count) { c.Right += o.Right; c.Wrong += o.Wrong; c.Missed += o.Missed }

func percent(n, of int) string {
	if of == 0 {
		return "–"
	}
	return fmt.Sprintf("%.0f%%", 100*float64(n)/float64(of))
}

// Precision is how much of what the tool reports is there.
func (c Count) Precision() string { return percent(c.Right, c.Right+c.Wrong) }

// Recall is how much of what is there the tool reports.
func (c Count) Recall() string { return percent(c.Right, c.Right+c.Missed) }

// Comparison is a tool on a project.
type Comparison struct {
	First, Final   Count // without and with the corrections
	Wrong, Missed  []string
	Outside        int // reported in files that do not count
	Unplaced       int // algorithms reported without a place: used or only available, it is not known
	Unknown        []string
	Doubtful       int
	Status, Reason string
}

// compare counts the findings of a tool.
func compare(p Project, ref *Reference, r *Result) Comparison {
	c := Comparison{Status: r.Status, Reason: r.Reason}
	if r.Status != Done {
		return c
	}
	found := map[unit]string{}
	for _, f := range r.Findings {
		family, known := Family(f.Name)
		if !known {
			c.Unknown = append(c.Unknown, f.Name)
		}
		if family == "" {
			continue
		}
		if len(f.Places) == 0 {
			c.Unplaced++
		}
		for _, at := range f.Places {
			file := at[:max(strings.LastIndexByte(at, ':'), 0)]
			if !p.InScope(file) {
				c.Outside++
				continue
			}
			u := unit{file, family}
			if found[u] == "" {
				found[u] = fmt.Sprintf("%s %s (%s)", at, family, f.Name)
			}
		}
	}
	first, final := map[unit]bool{}, map[unit]bool{}
	doubtful := map[unit]bool{}
	for _, u := range ref.Uses {
		k := unit{u.File, u.Family}
		if u.Doubtful != "" {
			doubtful[k] = true
			if found[k] != "" {
				c.Doubtful++
			}
			continue
		}
		if u.Added == nil {
			first[k] = true
		}
		if u.Removed == nil {
			final[k] = true
		}
	}
	count := func(real map[unit]bool) (n Count, wrong, missed []string) {
		for u, what := range found {
			switch {
			case doubtful[u]:
			case real[u]:
				n.Right++
			default:
				n.Wrong++
				wrong = append(wrong, what)
			}
		}
		for u := range real {
			if found[u] == "" {
				n.Missed++
				missed = append(missed, u.String())
			}
		}
		slices.Sort(wrong)
		slices.Sort(missed)
		return n, wrong, missed
	}
	c.First, _, _ = count(first)
	c.Final, c.Wrong, c.Missed = count(final)
	return c
}

// Score is the whole table.
type Score struct {
	Tools    []string
	Projects []Project // with a reference
	Missing  []string  // without
	Authors  []string
	Biased   bool // a reference was written by an author of a tool
	By       map[string]map[string]Comparison
}

// Score compares every tool on every project with a finished reference.
func (d Dir) Score() (*Score, error) {
	sel, err := d.Selection()
	if err != nil {
		return nil, err
	}
	s := &Score{By: map[string]map[string]Comparison{}}
	entries, err := os.ReadDir(filepath.Join(string(d), "results"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			s.Tools = append(s.Tools, e.Name())
			s.By[e.Name()] = map[string]Comparison{}
		}
	}
	var errs []error
	unknown := map[string]bool{}
	for _, p := range sel.Projects {
		ref, err := d.Reference(p)
		if errors.Is(err, fs.ErrNotExist) {
			s.Missing = append(s.Missing, p.ID)
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.Projects = append(s.Projects, p)
		s.Biased = s.Biased || !ref.Independent
		if !slices.Contains(s.Authors, ref.Author) {
			s.Authors = append(s.Authors, ref.Author)
		}
		for _, tool := range s.Tools {
			var r Result
			if err := read(d.result(tool, p.ID), &r); err != nil {
				errs = append(errs, fmt.Errorf("%s did not run on %s: say why with status %s or %s: %w", tool, p.ID, Failed, Unsupported, err))
				continue
			}
			if err := r.check(); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", d.result(tool, p.ID), err))
				continue
			}
			if r.Reference != ref.digest() {
				errs = append(errs, fmt.Errorf("the reference of %s changed after %s ran: write what changed as added or removed, with the reason", p.ID, tool))
			}
			c := compare(p, ref, &r)
			for _, n := range c.Unknown {
				unknown[n] = true
			}
			s.By[tool][p.ID] = c
		}
	}
	if len(unknown) > 0 {
		errs = append(errs, fmt.Errorf("these names are not in families.yaml: %s", strings.Join(slices.Sorted(maps.Keys(unknown)), ", ")))
	}
	return s, errors.Join(errs...)
}

// common are the projects that every tool read.
func (s *Score) common() (out []Project) {
	for _, p := range s.Projects {
		if !slices.ContainsFunc(s.Tools, func(t string) bool { return s.By[t][p.ID].Status != Done }) {
			out = append(out, p)
		}
	}
	return out
}

func (s *Score) total(tool string, of []Project) (first, final Count, read int) {
	for _, p := range of {
		if c := s.By[tool][p.ID]; c.Status == Done {
			first.add(c.First)
			final.add(c.Final)
			read++
		}
	}
	return first, final, read
}

// Write writes the tables in Markdown; with details also each mistake, to check it.
func (s *Score) Write(w io.Writer, details bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Reference: %d projects of %d, written by %s.\n", len(s.Projects), len(s.Projects)+len(s.Missing), cmp.Or(strings.Join(s.Authors, ", "), "nobody yet"))
	if s.Biased {
		b.WriteString("\n**Not independent**: an author of one of the tools wrote part of it.\n")
	}
	if len(s.Projects) > 0 && len(s.Tools) > 0 {
		row := func(cells ...string) { fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | ")) }
		totals := func(title string, of []Project) {
			fmt.Fprintf(&b, "\n## %s\n\n", title)
			row("Tool", "Projects", "Right", "Wrong", "Missed", "Precision", "Recall", "Before the corrections")
			b.WriteString("|---|--:|--:|--:|--:|--:|--:|--:|\n")
			for _, t := range s.Tools {
				first, c, n := s.total(t, of)
				row(t, fmt.Sprint(n), fmt.Sprint(c.Right), fmt.Sprint(c.Wrong), fmt.Sprint(c.Missed), c.Precision(), c.Recall(), first.Precision()+", "+first.Recall())
			}
		}
		totals("Projects that every tool read", s.common())
		totals("What each tool read", s.Projects)
		b.WriteString("\n## By project\n\nRight / wrong / missed.\n\n")
		row(append([]string{"Project", "Language", "Group"}, s.Tools...)...)
		b.WriteString("|---|---|---|" + strings.Repeat("--:|", len(s.Tools)) + "\n")
		for _, p := range s.Projects {
			cells := []string{p.ID, p.Language, p.Group}
			for _, t := range s.Tools {
				c := s.By[t][p.ID]
				text := c.Status
				if c.Status == Done {
					text = fmt.Sprintf("%d / %d / %d", c.Final.Right, c.Final.Wrong, c.Final.Missed)
				}
				cells = append(cells, text)
			}
			row(cells...)
		}
	}
	if details {
		for _, t := range s.Tools {
			for _, p := range s.Projects {
				c := s.By[t][p.ID]
				fmt.Fprintf(&b, "\n### %s on %s\n\n", t, p.ID)
				if c.Status != Done {
					fmt.Fprintf(&b, "%s: %s\n", c.Status, c.Reason)
					continue
				}
				fmt.Fprintf(&b, "Not counted: %d outside the files to read, %d doubtful, %d without a place.\n\n", c.Outside, c.Doubtful, c.Unplaced)
				for _, x := range c.Wrong {
					fmt.Fprintf(&b, "- wrong: %s\n", x)
				}
				for _, x := range c.Missed {
					fmt.Fprintf(&b, "- missed: %s\n", x)
				}
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
