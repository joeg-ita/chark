// Package openvex writes what is known about each vulnerability as an OpenVEX document.
package openvex

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"github.com/joeg-ita/chark/internal/vex"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "openvex"

// Format handled.
const Format = "openvex-json"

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
	if s.Metadata.VulnDB == nil {
		return fmt.Errorf("%w: the vulnerabilities were not looked for", plugin.ErrNoContent)
	}
	d, err := vex.Generate(s)
	if err != nil { // the format does not allow a document without statements
		return fmt.Errorf("%w: %w", plugin.ErrNoContent, err)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}
