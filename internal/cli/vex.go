package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"

	"github.com/joeg-ita/chark/pkg/api"
)

func (c *CLI) vexList() error {
	var l api.VEXDocumentList
	if err := c.callProject("GET", nil, &l, "vex"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"NAME", "STATEMENTS", "UPDATED", "BY"}, rows(l.Items, func(d api.VEXDocument) []string {
		return []string{d.Name, strconv.Itoa(d.Statements), when(&d.UpdatedAt), d.CreatedBy}
	}))
}

func (c *CLI) vexShow(name string) error {
	var doc json.RawMessage
	if err := c.callProject("GET", nil, &doc, "vex", name); err != nil {
		return err
	}
	enc := json.NewEncoder(c.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

type vexSetCmd struct {
	cli  *CLI
	Args struct {
		Name string `positional-arg-name:"name" description:"lower-case letters, digits and dashes"`
		File string `positional-arg-name:"file" description:"OpenVEX document, - for stdin"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (v *vexSetCmd) Execute([]string) error {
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
	if !json.Valid(b) {
		return errors.New("the document is not JSON")
	}
	var d api.VEXDocument
	if err := c.callProject("PUT", json.RawMessage(b), &d, "vex", v.Args.Name); err != nil {
		return err
	}
	return c.done(nil, "document %s saved with %d statements: they apply to the next scans", d.Name, d.Statements)
}

func (c *CLI) vexRemove(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "vex", name), "document %s removed", name)
}
