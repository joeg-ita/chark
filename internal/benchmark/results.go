package benchmark

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

// maxDocument limits what is read from a tool.
const maxDocument = 512 << 20

var withLine = regexp.MustCompile(`^(.+?)[#:]L?([0-9]+)(?:[-:,#][-0-9:,#L]*)?$`)

// Findings reads the algorithms in a CycloneDX JSON document, the same way for every tool. The
// places begin with root for the tools that say where the sources were.
func Findings(r io.Reader, root string) ([]Finding, error) {
	type component struct {
		Name             string
		CryptoProperties *struct{ AssetType string }
		Evidence         *struct {
			Occurrences []struct {
				Location string
				Line     int
			}
		}
		Components []json.RawMessage
	}
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(r, maxDocument)).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, errors.New("not a CycloneDX JSON document")
	}
	by := map[string][]string{}
	todo := doc.Components
	for len(todo) > 0 {
		var c component
		if err := json.Unmarshal(todo[0], &c); err != nil {
			return nil, err
		}
		todo = append(todo[1:], c.Components...)
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		places := by[c.Name]
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				file, line := o.Location, o.Line
				if m := withLine.FindStringSubmatch(file); m != nil {
					file = m[1]
					if line == 0 {
						fmt.Sscan(m[2], &line)
					}
				}
				file = path.Clean(strings.ReplaceAll(file, `\`, "/"))
				if root != "" {
					file = strings.TrimPrefix(file, path.Clean(root)+"/")
				}
				places = append(places, fmt.Sprintf("%s:%d", strings.TrimPrefix(file, "./"), line))
			}
		}
		by[c.Name] = places
	}
	out := []Finding{}
	for n, places := range by {
		slices.Sort(places)
		out = append(out, Finding{n, slices.Compact(places)})
	}
	slices.SortFunc(out, func(a, b Finding) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// Add records what a tool did on a project. The reference must be finished: who writes it must
// not know what the tools find.
func (d Dir) Add(tool, id string, r Result) error {
	p, err := d.Project(id)
	if err != nil {
		return err
	}
	ref, err := d.Reference(p)
	if err != nil {
		return fmt.Errorf("the reference comes before the results: %w", err)
	}
	r.Reference = ref.digest()
	if err := r.check(); err != nil {
		return err
	}
	if !slug.MatchString(tool) {
		return fmt.Errorf("%q is not a name for a tool: lower case letters, digits, - . _", tool)
	}
	return save(d.result(tool, id), "", r)
}

func (r *Result) check() error {
	switch {
	case r.Status != Done && r.Status != Failed && r.Status != Unsupported:
		return fmt.Errorf("status must be %s, %s or %s", Done, Failed, Unsupported)
	case r.Status != Done && (r.Reason == "" || len(r.Findings) > 0):
		return fmt.Errorf("%s needs a reason, and no findings", r.Status)
	case r.Version == "" || r.Command == "" && r.Status == Done || !isDate(r.Date):
		return errors.New("version, command and date are required")
	}
	return nil
}
