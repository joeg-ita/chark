// Package pqc assesses the crypto assets of a scan with the profiles for the transition to
// post-quantum cryptography.
package pqc

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "pqc"

// Config of the plugin.
type Config struct {
	// Profiles applied when a request does not name others.
	Profiles []string `yaml:"profiles"`
	// ProfileFiles are profiles to add to those of chark, or that replace one with the same ID.
	ProfileFiles []string `yaml:"profile_files"`
}

// Factory creates the analyzer.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	c := Config{Profiles: []string{"nist-ir8547", "eu-pqc-roadmap"}}
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	a := &Analyzer{known: map[string]*pqc.Profile{}}
	for _, p := range pqc.Builtin() {
		a.known[p.ID] = p
	}
	for _, f := range c.ProfileFiles {
		p, err := pqc.Load(f)
		if err != nil {
			return nil, err
		}
		a.known[p.ID] = p
	}
	if len(c.Profiles) == 0 {
		return nil, fmt.Errorf("profiles: at least one of %s", a.names())
	}
	var err error
	a.defaults, err = a.choose(c.Profiles)
	return a, err
}

// Analyzer implements plugin.Analyzer.
type Analyzer struct {
	known    map[string]*pqc.Profile
	defaults []*pqc.Profile
}

// Name implements plugin.Plugin.
func (*Analyzer) Name() string { return Name }

// Offline implements plugin.Offline.
func (*Analyzer) Offline() bool { return true }

// Requires implements plugin.Analyzer.
func (*Analyzer) Requires() []string { return []string{"components", "crypto-providers"} }

// Provides implements plugin.Analyzer.
func (*Analyzer) Provides() []string { return []string{"pqc"} }

// Analyze implements plugin.Analyzer.
func (a *Analyzer) Analyze(_ context.Context, s *model.Scan) error {
	return a.Assess(s, nil, s.Metadata.StartedAt, pqc.Context{})
}

// Assess replaces the assessment of a scan, also of an old one, with that of the profiles
// given, or of the default ones, at a day.
func (a *Analyzer) Assess(s *model.Scan, profiles []string, day time.Time, context pqc.Context) error {
	list := a.defaults
	if len(profiles) > 0 {
		var err error
		if list, err = a.choose(profiles); err != nil {
			return err
		}
	}
	s.PQC = pqc.AssessWith(s, list, day, context)
	return nil
}

func (a *Analyzer) choose(ids []string) ([]*pqc.Profile, error) {
	var out []*pqc.Profile
	for _, id := range ids {
		p := a.known[id]
		if p == nil {
			return nil, fmt.Errorf("unknown profile %q: the profiles are %s", id, a.names())
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *Analyzer) names() string {
	var out []string
	for id := range a.known {
		out = append(out, id)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}
