// Package output reads the option --format and writes the reports.
package output

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Output is a report to write: to stdout without a path.
type Output struct{ Format, Path string }

// Parse reads "-f fmt" and "-f fmt=file". At most one format can go to stdout.
func Parse(specs []string, def, dir string) ([]Output, error) {
	if len(specs) == 0 {
		specs = []string{def}
	}
	var outs []Output
	stdout := 0
	for _, s := range specs {
		for _, part := range strings.Split(s, ",") {
			f, p, _ := strings.Cut(strings.TrimSpace(part), "=")
			if f == "" {
				return nil, fmt.Errorf("empty format in %q", s)
			}
			if p == "" || p == "-" {
				stdout++
				p = ""
			} else if dir != "" && !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			outs = append(outs, Output{Format: f, Path: p})
		}
	}
	if stdout > 1 {
		return nil, errors.New("only one format can be written to stdout: give the others a file (-f FORMAT=FILE)")
	}
	return outs, nil
}

// Check fails if a format is not among those available.
func Check(outs []Output, available []string) error {
	for _, o := range outs {
		if !slices.Contains(available, o.Format) {
			return fmt.Errorf("unknown format %q (available: %s)", o.Format, strings.Join(slices.Sorted(slices.Values(available)), ", "))
		}
	}
	return nil
}

// WriteFile writes to a temporary name and then renames, so a failure never leaves a
// truncated file.
func WriteFile(path string, mode fs.FileMode, fn func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".chark-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(fn(tmp), tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
