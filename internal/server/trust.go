package server

import (
	"errors"
	"net/http"
	"slices"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/trust"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

const (
	maxTrustRows   = 100_000 // certificates and keys that are compared
	maxTrustGroups = 200
)

// trustMap says who trusts whom. What the caller cannot see is not there, not even in a count.
func (s *Server) trustMap(q *request) (any, error) {
	var in store.Scope
	in.All, in.Projects = authz.Projects(q.principal, authz.ScansRead)
	o := trust.Options{Max: maxTrustGroups}
	var all string
	var err error
	for name, to := range map[string]*string{"project": &o.Project, "fingerprint": &o.Fingerprint, "all": &all} {
		if *to, err = q.param(name); err != nil {
			return nil, err
		}
	}
	if o.Fingerprint, err = fingerprint(o.Fingerprint); err != nil {
		return nil, err
	}
	if all != "" && all != "true" && all != "false" {
		return nil, invalid("all must be true or false")
	}
	o.All = all == "true"
	if o.Project != "" { // a wrong name must not look like a project without keys
		p, err := s.Store.ProjectBySlug(q.Context(), o.Project)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err != nil || p.ArchivedAt != nil || !in.All && !slices.Contains(in.Projects, p.ID) {
			return nil, fail(http.StatusNotFound, api.CodeNotFound, "no such project")
		}
	}
	rows, err := s.Store.Trust(q.Context(), in, maxTrustRows+1)
	if err != nil {
		return nil, err
	}
	if len(rows) > maxTrustRows {
		return nil, invalid("the certificates and the keys are too many to compare: more than %d", maxTrustRows)
	}
	out, err := trust.Map(rows, func(certificates []string) (map[string]model.CertificateProof, error) {
		return s.Store.TrustProofs(q.Context(), in, certificates)
	}, o)
	if err != nil {
		return nil, err
	}
	out.EveryProject = in.All
	out.Coverage, err = s.coverage(q, in)
	return out, err
}
