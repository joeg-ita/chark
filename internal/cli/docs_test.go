package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jessevdk/go-flags"
	"gopkg.in/yaml.v3"
)

// Every command must be in the reference of the documentation, in both languages, and every
// long option of the commands that scan.
func TestDocsCommands(t *testing.T) {
	p := flags.NewNamedParser("chark", 0)
	(&CLI{}).addCommands(p)
	var want []string
	var walk func(prefix string, c *flags.Command)
	walk = func(prefix string, c *flags.Command) {
		for _, sub := range c.Commands() {
			name := prefix + " " + sub.Name
			if len(sub.Commands()) == 0 {
				want = append(want, "`"+name)
			}
			if name == "chark scan" {
				for _, o := range sub.Options() {
					want = append(want, "--"+o.LongName)
				}
			}
			walk(name, sub)
		}
	}
	walk("chark", p.Command)
	if len(want) < 60 {
		t.Fatalf("only %d commands and options found: %q", len(want), want)
	}
	for _, f := range []string{"cli.md", "cli.it.md"} {
		b, err := os.ReadFile("../../docs/content/guida/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			// Followed by an argument or by the end of the code: "scan" is not "scans".
			if !strings.Contains(string(b), w+" ") && !strings.Contains(string(b), w+"`") {
				t.Errorf("%s does not have %s", f, w)
			}
		}
	}
}

// The site would show a page in English in place of one that is not translated.
func TestDocsLanguages(t *testing.T) {
	const root = "../../docs/content"
	pages := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		page, ok := strings.CutSuffix(p, ".md")
		if err != nil || d.IsDir() || !ok {
			return err
		}
		pages++
		other := page + ".it.md"
		if en, italian := strings.CutSuffix(page, ".it"); italian {
			other = en + ".md"
		}
		if _, err := os.Stat(other); err != nil {
			t.Errorf("%s has no %s", p, filepath.Base(other))
		}
		return nil
	})
	if err != nil || pages == 0 {
		t.Errorf("%d pages, %v", pages, err)
	}
}

// Search engines show the title and the description of a page: each page has its own, of a length
// that they do not cut.
func TestDocsDescriptions(t *testing.T) {
	const root = "../../docs/content"
	seen := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var front struct{ Title, Description string }
		rest, ok := strings.CutPrefix(string(b), "---\n")
		head, _, closed := strings.Cut(rest, "\n---\n")
		if !ok || !closed {
			t.Errorf("%s does not begin with a title and a description", p)
			return nil
		}
		if err := yaml.Unmarshal([]byte(head), &front); err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		for _, f := range []struct {
			name, text string
			min, max   int
		}{{"title", front.Title, 20, 60}, {"description", front.Description, 70, 165}} {
			if n := utf8.RuneCountInString(f.text); n < f.min || n > f.max {
				t.Errorf("%s: the %s has %d characters, not from %d to %d", p, f.name, n, f.min, f.max)
			}
			if other := seen[f.text]; other != "" {
				t.Errorf("%s and %s have the same %s", p, other, f.name)
			}
			seen[f.text] = p
		}
		return nil
	})
	if err != nil || len(seen) == 0 {
		t.Errorf("%d texts, %v", len(seen), err)
	}
}
