// Package table writes a human-readable summary of the scan.
package table

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "table"

// Format handled.
const Format = "table"

// Factory creates the reporter.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return reporter{}, nil
}

type reporter struct{}

func (reporter) Name() string      { return Name }
func (reporter) Offline() bool     { return true }
func (reporter) Formats() []string { return []string{Format} }

func (reporter) Write(_ context.Context, s *model.Scan, _ string, w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVERSION\tTYPE\tECOSYSTEM\tSCOPE\tLOCATION")
	n := 0
	for _, c := range s.Components {
		if c.ID == s.Metadata.Target.Root {
			continue
		}
		n++
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + c.Name
		}
		loc := ""
		if len(c.Locations) > 0 {
			loc = c.Locations[0]
			if len(c.Locations) > 1 {
				loc += fmt.Sprintf(" (+%d)", len(c.Locations)-1)
			}
		}
		version := c.Version
		if version == "" {
			version = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, version, c.Type, dash(c.Ecosystem), dash(c.Scope), loc)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	st := s.Metadata.Stats
	fmt.Fprintf(w, "\n%d components in %s · %d files, %d archives, %d skipped · %.1fs\n",
		n, s.Metadata.Target.Name, st.Files, st.Archives, st.Skipped, s.Metadata.Duration)
	if k := len(s.Metadata.Warnings); k > 0 {
		fmt.Fprintf(w, "%d warnings:\n", k)
		for i, wr := range s.Metadata.Warnings {
			if i == 10 {
				fmt.Fprintf(w, "  … %d more (see chark-json)\n", k-10)
				break
			}
			msg, _, _ := strings.Cut(wr.Message, "\n")
			fmt.Fprintf(w, "  %s: %s\n", strings.TrimSpace(wr.Plugin+" "+wr.Location), msg)
		}
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
