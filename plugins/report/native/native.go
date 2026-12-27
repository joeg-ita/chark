// Package native writes the complete scan graph in the chark-json format, which
// `chark report` and (later) `chark diff` read back without scanning again.
package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "native"

// Format handled.
const Format = "chark-json"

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
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// Read decodes a chark-json document.
func Read(r io.Reader) (*model.Scan, error) {
	s := model.New()
	if err := json.NewDecoder(r).Decode(s); err != nil {
		return nil, fmt.Errorf("reading chark-json: %w", err)
	}
	if s.Schema != model.SchemaVersion {
		return nil, fmt.Errorf("chark-json schema %q not supported (expected %q)", s.Schema, model.SchemaVersion)
	}
	return s, nil
}
