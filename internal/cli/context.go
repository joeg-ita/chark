package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/api"
)

func (c *CLI) contextList() error {
	var l api.CryptoContextList
	if err := c.callProject("GET", nil, &l, "context"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"NAME", "STATEMENTS", "EXPIRED", "UPDATED", "BY"}, rows(l.Items, func(d api.CryptoContextInfo) []string {
		return []string{d.Name, strconv.Itoa(d.Statements), strconv.Itoa(d.Expired), when(&d.UpdatedAt), d.CreatedBy}
	}))
}

func (c *CLI) contextShow(name string) error {
	var d api.CryptoContext
	if err := c.callProject("GET", nil, &d, "context", name); err != nil {
		return err
	}
	if c.global.JSON {
		return c.show(d, nil, nil)
	}
	// What is not printable is escaped by YAML.
	enc := yaml.NewEncoder(c.Stdout)
	enc.SetIndent(2)
	return enc.Encode(d)
}

type contextSetCmd struct {
	cli  *CLI
	Args struct {
		Name string `positional-arg-name:"name" description:"lower-case letters, digits and dashes"`
		File string `positional-arg-name:"file" description:"YAML document, - for stdin"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (v *contextSetCmd) Execute([]string) error {
	c := v.cli
	var b []byte
	var err error
	if v.Args.File == "-" {
		b, err = io.ReadAll(c.Stdin)
	} else {
		b, err = os.ReadFile(v.Args.File)
	}
	if err != nil {
		return err
	}
	var in api.CryptoContext
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("%s: %w", v.Args.File, err)
	}
	var d api.CryptoContextInfo
	if err := c.callProject("PUT", in, &d, "context", v.Args.Name); err != nil {
		return err
	}
	if d.Expired > 0 {
		fmt.Fprintf(c.Stderr, "note: %d statements have expired and do not count\n", d.Expired)
	}
	return c.done(nil, "document %s saved with %d statements: they count from now, also for the scans already made", d.Name, d.Statements)
}

func (c *CLI) contextRemove(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "context", name), "document %s removed", name)
}
