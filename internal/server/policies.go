package server

import (
	"context"
	"errors"

	"github.com/joeg-ita/chark/internal/policy"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

const (
	// maxPolicies is how many policies a project can have: each check runs them all.
	maxPolicies = 20
	maxRego     = 256 << 10
)

func toPolicy(p store.Policy) api.Policy {
	return api.Policy{Name: p.Name, Rego: p.Rego, CreatedBy: p.CreatedByName, UpdatedAt: p.UpdatedAt}
}

func (s *Server) listPolicies(q *request) (any, error) {
	ps, err := s.Store.ListPolicies(q.Context(), q.project.ID)
	return api.PolicyList{Items: convert(ps, toPolicy)}, err
}

func checkPolicy(name, rego string) error {
	if len(rego) > maxRego {
		return invalid("the policy is over %d bytes", maxRego)
	}
	if err := policy.Check(policy.Policy{Name: name, Rego: rego}); err != nil {
		return invalid("%v", err)
	}
	return nil
}

func (s *Server) setPolicy(q *request) (any, error) {
	name := q.PathValue("name")
	if err := checkSlug(name); err != nil {
		return nil, err
	}
	var in api.SetPolicyRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if err := checkPolicy(name, in.Rego); err != nil {
		return nil, err
	}
	all, err := s.Store.ListPolicies(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	known := false
	for _, p := range all {
		known = known || p.Name == name
	}
	if !known && len(all) >= maxPolicies {
		return nil, invalid("a project can have at most %d policies", maxPolicies)
	}
	p := store.Policy{ProjectID: q.project.ID, Name: name, Rego: in.Rego, CreatedBy: q.principal.ID, CreatedByName: q.principal.Name, UpdatedAt: s.now()}
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "policy.set", "policy", name), tx.SetPolicy(ctx, p)
	})
	return toPolicy(p), err
}

func (s *Server) removePolicy(q *request) (any, error) {
	name := q.PathValue("name")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "policy.remove", "policy", name), tx.DeletePolicy(ctx, q.project.ID, name)
	})
}

func (s *Server) checkPolicies(q *request) (any, error) {
	all, err := s.Store.ListPolicies(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	var ps []policy.Policy
	for _, p := range all {
		ps = append(ps, policy.Policy{Name: p.Name, Rego: p.Rego})
	}
	return s.evaluate(q, ps)
}

func (s *Server) testPolicy(q *request) (any, error) {
	var in api.TestPolicyRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if err := checkPolicy("test", in.Rego); err != nil {
		return nil, err
	}
	return s.evaluate(q, []policy.Policy{{Name: "test", Rego: in.Rego}})
}

func (s *Server) evaluate(q *request, ps []policy.Policy) (any, error) {
	result, err := s.result(q, q.PathValue("scan"))
	if err != nil {
		return nil, err
	}
	vs, err := s.Jobs.Evaluate(q.Context(), result, ps)
	if errors.Is(err, policy.ErrInvalid) {
		return nil, invalid("%v", err)
	}
	if err != nil {
		return nil, err
	}
	out := api.PolicyResult{Passed: len(ps) > 0 && policy.Denied(vs) == 0, Policies: []string{}, Violations: []api.PolicyViolation{}}
	for _, p := range ps {
		out.Policies = append(out.Policies, p.Name)
	}
	for _, v := range vs {
		out.Violations = append(out.Violations, api.PolicyViolation{Policy: v.Policy, Level: v.Level, Message: v.Message})
	}
	return out, nil
}
