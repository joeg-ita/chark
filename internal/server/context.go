package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

// maxContexts is how many documents about its cryptography a project can have: each report reads
// them all.
const maxContexts = 20

func (s *Server) toContext(d store.CryptoContext) (api.CryptoContextInfo, api.CryptoContext, error) {
	var c api.CryptoContext
	err := json.Unmarshal(d.Data, &c)
	out := api.CryptoContextInfo{Name: d.Name, Statements: len(c.Statements), CreatedBy: d.CreatedByName, UpdatedAt: d.UpdatedAt}
	for _, st := range c.Statements {
		if pqc.Expired(st, s.now()) {
			out.Expired++
		}
	}
	return out, c, err
}

func (s *Server) listContexts(q *request) (any, error) {
	ds, err := s.Store.ListCryptoContexts(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	out := api.CryptoContextList{Items: []api.CryptoContextInfo{}}
	for _, d := range ds {
		info, _, err := s.toContext(d)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, info)
	}
	return out, nil
}

func (s *Server) getContext(q *request) (any, error) {
	d, err := s.Store.CryptoContext(q.Context(), q.project.ID, q.PathValue("name"))
	if err != nil {
		return nil, err
	}
	_, c, err := s.toContext(d)
	return c, err
}

func (s *Server) setContext(q *request) (any, error) {
	name := q.PathValue("name")
	if err := checkSlug(name); err != nil {
		return nil, err
	}
	var in api.CryptoContext
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if err := pqc.CheckContext(in); err != nil {
		return nil, invalid("%v", err)
	}
	targets := map[string]bool{}
	for i, st := range in.Statements { // a wrong name would silently match nothing
		if st.Target == "" || targets[st.Target] {
			continue
		}
		if _, err := s.Store.Target(q.Context(), q.project.ID, st.Target); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, invalid("statement %d: no target %q in the project", i+1, st.Target)
			}
			return nil, err
		}
		targets[st.Target] = true
	}
	all, err := s.Store.ListCryptoContexts(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	if len(all) >= maxContexts && !slices.ContainsFunc(all, func(d store.CryptoContext) bool { return d.Name == name }) {
		return nil, invalid("a project can have at most %d documents about its cryptography", maxContexts)
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	d := store.CryptoContext{ProjectID: q.project.ID, Name: name, Data: b, CreatedBy: q.principal.ID, CreatedByName: q.principal.Name, UpdatedAt: s.now()}
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		ev := s.event(q, "context.set", "context", name)
		harmless := 0
		for _, st := range in.Statements {
			if st.Purpose != "" {
				harmless++
			}
		}
		ev.Details = map[string]string{"statements": strconv.Itoa(len(in.Statements)), "harmless": strconv.Itoa(harmless)}
		return ev, tx.SetCryptoContext(ctx, d)
	})
	if err != nil {
		return nil, err
	}
	info, _, err := s.toContext(d)
	return info, err
}

func (s *Server) removeContext(q *request) (any, error) {
	name := q.PathValue("name")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "context.remove", "context", name), tx.DeleteCryptoContext(ctx, q.project.ID, name)
	})
}
