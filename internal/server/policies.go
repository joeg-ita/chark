package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/policy"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

const (
	// maxPolicies is how many policies a project can have, and the server: each check runs them all.
	maxPolicies = 20
	maxRego     = 256 << 10
	// maxExceptions is how many exceptions a project can have, with the expired ones.
	maxExceptions = 1000
	// maxExceptionAge: what is accepted for longer is not an exception.
	maxExceptionAge = 366 * 24 * time.Hour
)

func toPolicy(p store.Policy) api.Policy {
	return api.Policy{Name: p.Name, Global: p.ProjectID == "", Rego: p.Rego, CreatedBy: p.CreatedByName, UpdatedAt: p.UpdatedAt}
}

func (s *Server) listPolicies(q *request) (any, error) {
	ps, err := s.policies(q)
	return api.PolicyList{Items: convert(ps, toPolicy)}, err
}

func (s *Server) listGlobalPolicies(q *request) (any, error) {
	ps, err := s.Store.ListPolicies(q.Context(), "")
	return api.PolicyList{Items: convert(ps, toPolicy)}, err
}

// policies returns those that the project must respect: of the server first, then its own.
func (s *Server) policies(q *request) ([]store.Policy, error) {
	global, err := s.Store.ListPolicies(q.Context(), "")
	if err != nil {
		return nil, err
	}
	own, err := s.Store.ListPolicies(q.Context(), q.project.ID)
	return append(global, own...), err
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

// setPolicy is also for the policies of the server: there the request has no project.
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
		return nil, invalid("at most %d policies: remove one first", maxPolicies)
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
	all, err := s.policies(q)
	if err != nil {
		return nil, err
	}
	exceptions, err := s.Store.ListExceptions(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	sc, err := s.Store.Scan(q.Context(), q.project.ID, q.PathValue("scan"))
	if err != nil {
		return nil, err
	}
	now := s.now()
	exceptions = slices.DeleteFunc(exceptions, func(e store.Exception) bool {
		return !e.ExpiresAt.After(now) || e.TargetID != "" && e.TargetID != sc.TargetID
	})
	var ps []policy.Policy
	for _, p := range all {
		ps = append(ps, policy.Policy{Name: p.Name, Rego: p.Rego, Global: p.ProjectID == ""})
	}
	return s.evaluate(q, ps, exceptions)
}

func (s *Server) testPolicy(q *request) (any, error) {
	var in api.TestPolicyRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if err := checkPolicy("test", in.Rego); err != nil {
		return nil, err
	}
	return s.evaluate(q, []policy.Policy{{Name: "test", Rego: in.Rego}}, nil)
}

func (s *Server) evaluate(q *request, ps []policy.Policy, exceptions []store.Exception) (any, error) {
	result, declared, err := s.result(q, q.PathValue("scan"))
	if err != nil {
		return nil, err
	}
	pr, err := toProject(q.project)
	if err != nil {
		return nil, err
	}
	vs, err := s.Jobs.Evaluate(q.Context(), result, pr.Settings.DisabledPlugins, declared, ps)
	if errors.Is(err, policy.ErrInvalid) {
		return nil, invalid("%v", err)
	}
	if err != nil {
		return nil, err
	}
	out := api.PolicyResult{Passed: len(ps) > 0, Policies: []string{}, Violations: []api.PolicyViolation{}}
	for _, p := range ps {
		out.Policies = append(out.Policies, p.Name)
		if p.Global {
			out.Global = append(out.Global, p.Name)
		}
	}
	for _, v := range vs {
		r := api.PolicyViolation{Policy: v.Policy, Level: v.Level, Message: v.Message, Global: v.Global}
		// The exceptions are sorted: the one that lasts longer counts.
		if i := slices.IndexFunc(exceptions, func(e store.Exception) bool {
			return !v.Rest && e.Global == v.Global && e.Policy == v.Policy && e.Message == v.Message
		}); i >= 0 {
			e := s.toException(exceptions[i])
			r.Exception = &e
		} else if v.Level == policy.Deny {
			out.Passed = false
		}
		out.Violations = append(out.Violations, r)
	}
	return out, nil
}

func (s *Server) toException(e store.Exception) api.Exception {
	return api.Exception{ID: e.ID, Policy: e.Policy, Global: e.Global, Message: e.Message, Target: e.Target, Reason: e.Reason,
		CreatedBy: e.CreatedByName, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt, Expired: !e.ExpiresAt.After(s.now())}
}

func (s *Server) listExceptions(q *request) (any, error) {
	es, err := s.Store.ListExceptions(q.Context(), q.project.ID)
	return api.ExceptionList{Items: convert(es, s.toException)}, err
}

func (s *Server) exceptionEvent(q *request, action string, e store.Exception) store.AuditEvent {
	ev := s.event(q, action, "exception", e.ID)
	ev.Details = map[string]string{"policy": e.Policy, "global": strconv.FormatBool(e.Global), "message": e.Message, "reason": e.Reason, "expires": e.ExpiresAt.UTC().Format(time.RFC3339)}
	if e.Target != "" {
		ev.Details["target"] = e.Target
	}
	return ev
}

func (s *Server) createException(q *request) (any, error) {
	var in api.CreateExceptionRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	// Who must respect the policies of the server cannot be who excuses from them.
	if in.Global && !authz.Can(q.principal, authz.GlobalPoliciesWrite, nil) {
		return nil, fail(http.StatusForbidden, api.CodeForbidden, "only a security-admin can accept a violation of a policy of the server")
	}
	now := s.now()
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case in.Message == "" || in.Reason == "":
		return nil, invalid("message and reason are required")
	case !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(maxExceptionAge)):
		return nil, invalid("expiresAt must be in the future, within one year")
	}
	e := store.Exception{ProjectID: q.project.ID, Policy: in.Policy, Global: in.Global, Message: in.Message, Reason: in.Reason, CreatedBy: q.principal.ID, CreatedAt: now, ExpiresAt: in.ExpiresAt}
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		owner := q.project.ID
		if in.Global {
			owner = ""
		}
		ps, err := tx.ListPolicies(ctx, owner)
		if err != nil {
			return store.AuditEvent{}, err
		}
		if !slices.ContainsFunc(ps, func(p store.Policy) bool { return p.Name == in.Policy }) {
			return store.AuditEvent{}, fail(http.StatusNotFound, api.CodeNotFound, "no such policy")
		}
		if in.Target != "" {
			t, err := tx.Target(ctx, q.project.ID, in.Target)
			if err != nil {
				return store.AuditEvent{}, err
			}
			e.TargetID = t.ID
		}
		all, err := tx.ListExceptions(ctx, q.project.ID)
		if err != nil {
			return store.AuditEvent{}, err
		}
		if len(all) >= maxExceptions {
			return store.AuditEvent{}, invalid("a project can have at most %d exceptions: remove the expired ones", maxExceptions)
		}
		e, err = tx.CreateException(ctx, e)
		return s.exceptionEvent(q, "exception.create", e), err
	})
	if err != nil {
		return nil, err
	}
	return s.toException(e), nil
}

func (s *Server) removeException(q *request) (any, error) {
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		e, err := tx.DeleteException(ctx, q.project.ID, q.PathValue("exception"))
		return s.exceptionEvent(q, "exception.remove", e), err
	})
}
