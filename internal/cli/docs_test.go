package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/jessevdk/go-flags"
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
