package server

import (
	"context"
	"encoding/json"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/vex"
	"github.com/joeg-ita/chark/pkg/api"
)

// maxVEX is how many documents a project can have: each scan reads them all.
const maxVEX = 100

func toVEX(d store.VEXDocument) api.VEXDocument {
	return api.VEXDocument{Name: d.Name, Statements: d.Statements, CreatedBy: d.CreatedByName, UpdatedAt: d.UpdatedAt}
}

func (s *Server) listVEX(q *request) (any, error) {
	ds, err := s.Store.ListVEX(q.Context(), q.project.ID)
	return api.VEXDocumentList{Items: convert(ds, toVEX)}, err
}

func (s *Server) getVEX(q *request) (any, error) {
	d, err := s.Store.VEX(q.Context(), q.project.ID, q.PathValue("name"))
	return json.RawMessage(d.Data), err
}

func (s *Server) setVEX(q *request) (any, error) {
	name := q.PathValue("name")
	if err := checkSlug(name); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := q.decode(&raw); err != nil {
		return nil, err
	}
	doc, err := vex.Parse(raw)
	if err != nil {
		return nil, invalid("%v", err)
	}
	all, err := s.Store.ListVEX(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	known := false
	for _, d := range all {
		known = known || d.Name == name
	}
	if !known && len(all) >= maxVEX {
		return nil, invalid("a project can have at most %d VEX documents", maxVEX)
	}
	d := store.VEXDocument{ProjectID: q.project.ID, Name: name, Data: raw, Statements: len(doc.Statements), CreatedBy: q.principal.ID, CreatedByName: q.principal.Name, UpdatedAt: s.now()}
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		ev := s.event(q, "vex.set", "vex", name)
		ev.Details = map[string]string{"document": doc.ID, "author": doc.Author}
		return ev, tx.SetVEX(ctx, d)
	})
	return toVEX(d), err
}

func (s *Server) removeVEX(q *request) (any, error) {
	name := q.PathValue("name")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "vex.remove", "vex", name), tx.DeleteVEX(ctx, q.project.ID, name)
	})
}
