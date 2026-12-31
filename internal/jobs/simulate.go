package jobs

import (
	"context"
	"time"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/simulate"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Simulate says what would change in the result of a scan with other versions of its components.
// Nothing is saved. Both sides are looked at with the data of today, or with that of the day the
// scan was asked for: otherwise what is new in the data would look like an effect of the upgrades.
func (s *Service) Simulate(ctx context.Context, projectID string, result []byte, disabled []string, declared pqc.Context, req api.SimulationRequest) (*api.Simulation, error) {
	var scans [3]*model.Scan
	for i := range scans {
		var err error
		if scans[i], err = decode(result); err != nil {
			return nil, err
		}
	}
	stored, before, after := scans[0], scans[1], scans[2]
	reg, err := s.readiness(disabled)
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	docs, err := statements(ctx, s.store, projectID)
	if err != nil {
		return nil, err
	}
	var match simulate.Matcher
	look := func(_, scan *model.Scan) error {
		scan.Vulnerabilities, scan.Metadata.VulnDB = nil, nil
		return nil
	}
	if s.Vulns != nil {
		m := &vulndb.Matcher{DB: s.Vulns, Now: s.now}
		if v := stored.Metadata.VulnDB; v != nil && v.AsOf != nil {
			at := *v.AsOf
			m = &vulndb.Matcher{DB: s.Vulns.AsOf(at), Now: func() time.Time { return at }, AsOf: &at}
		}
		match = m.Match
		look = func(old, scan *model.Scan) error { return lookAgain(ctx, m, old, scan, docs) }
	}
	if err := look(stored, before); err != nil {
		return nil, err
	}
	if err := s.assess(reg, before, declared, nil); err != nil {
		return nil, err
	}
	plan, err := simulate.Make(ctx, before, req, match)
	if err != nil {
		return nil, err
	}
	plan.Apply(after)
	if err := look(before, after); err != nil {
		return nil, err
	}
	if err := s.assess(reg, after, declared, nil); err != nil {
		return nil, err
	}
	out := plan.Result(before, after)
	out.Before, out.After = summary(before), summary(after)
	return out, nil
}
