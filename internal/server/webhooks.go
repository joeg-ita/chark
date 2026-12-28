package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"

	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// maxWebhooks is how many webhooks a project can have.
const maxWebhooks = 10

func toWebhook(w store.Webhook) api.Webhook {
	return api.Webhook{Name: w.Name, Host: w.Host, Format: w.Format, Threshold: w.Threshold, CreatedBy: w.CreatedByName, UpdatedAt: w.UpdatedAt}
}

func (s *Server) listWebhooks(q *request) (any, error) {
	ws, err := s.Store.ListWebhooks(q.Context(), q.project.ID)
	return api.WebhookList{Items: convert(ws, toWebhook)}, err
}

func (s *Server) setWebhook(q *request) (any, error) {
	name := q.PathValue("name")
	if err := checkSlug(name); err != nil {
		return nil, err
	}
	var in api.SetWebhookRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if s.Jobs.Secrets == nil {
		return nil, fail(http.StatusConflict, api.CodeNotConfigured, "this server has no key to encrypt the webhooks (secrets_key_file)")
	}
	all, err := s.Store.ListWebhooks(q.Context(), q.project.ID)
	if err != nil {
		return nil, err
	}
	w := store.Webhook{ProjectID: q.project.ID, Name: name, Format: webhook.JSON, Threshold: model.SeverityHigh}
	var to jobs.Destination
	known := false
	for _, x := range all {
		if x.Name == name {
			known, w = true, x
		}
	}
	switch {
	case known:
		// With a new URL the secret can be replaced too: a key that was changed is not a dead end.
		if to, err = s.Jobs.OpenWebhook(w); err != nil && in.URL == "" {
			return nil, fail(http.StatusConflict, api.CodeConflict, "the webhook cannot be read: give its URL again")
		}
	case len(all) >= maxWebhooks:
		return nil, invalid("a project can have at most %d webhooks", maxWebhooks)
	}
	to.URL = cmp.Or(in.URL, to.URL)
	w.Format, w.Threshold = cmp.Or(in.Format, w.Format), cmp.Or(in.Threshold, w.Threshold)
	if w.Host, err = s.Jobs.Webhooks.Check(to.URL); errors.Is(err, webhook.ErrDisabled) {
		return nil, fail(http.StatusConflict, api.CodeNotConfigured, err.Error())
	} else if err != nil {
		return nil, invalid("%v", err)
	}
	if w.Format != webhook.JSON && w.Format != webhook.Slack {
		return nil, invalid("the format must be json or slack")
	}
	if !webhook.ValidThreshold(w.Threshold) {
		return nil, invalid("the threshold must be critical, high, medium, low, unknown or kev")
	}
	issued := ""
	switch {
	case w.Format == webhook.Slack:
		to.Secret = "" // nobody would verify it
	case to.Secret == "" || in.NewSecret:
		to.Secret = webhook.NewSecret()
		issued = to.Secret
	}
	if w.Sealed, err = s.Jobs.SealWebhook(w.ProjectID, name, to); err != nil {
		return nil, err
	}
	w.CreatedBy, w.CreatedByName, w.UpdatedAt = q.principal.ID, q.principal.Name, s.now()
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		ev := s.event(q, "webhook.set", "webhook", name)
		ev.Details = map[string]string{"host": w.Host, "format": w.Format, "threshold": w.Threshold}
		return ev, tx.SetWebhook(ctx, w)
	})
	out := toWebhook(w)
	out.Secret = issued
	return out, err
}

func (s *Server) removeWebhook(q *request) (any, error) {
	name := q.PathValue("name")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "webhook.remove", "webhook", name), tx.DeleteWebhook(ctx, q.project.ID, name)
	})
}

func (s *Server) testWebhook(q *request) (any, error) {
	w, err := s.Store.Webhook(q.Context(), q.project.ID, q.PathValue("name"))
	if err != nil {
		return nil, err
	}
	out := api.WebhookTest{Delivered: true}
	if err := s.Jobs.TestWebhook(q.Context(), q.project, w); err != nil {
		out = api.WebhookTest{Error: err.Error()}
	}
	ev := s.event(q, "webhook.test", "webhook", w.Name)
	ev.Details = map[string]string{"host": w.Host}
	if !out.Delivered {
		ev.Outcome = store.OutcomeFailure
	}
	return out, s.Store.AppendAudit(q.Context(), ev)
}

func toDelivery(d store.Delivery) api.WebhookDelivery {
	out := api.WebhookDelivery{ID: d.ID, Status: "waiting", Attempts: d.Attempts, Error: d.Error, CreatedAt: d.CreatedAt, NextAt: d.NextAt, EndedAt: d.EndedAt}
	switch {
	case d.EndedAt != nil && d.Error == "":
		out.Status = "delivered"
	case d.EndedAt != nil:
		out.Status = "failed"
	}
	return out
}

func (s *Server) listDeliveries(q *request) (any, error) {
	w, err := s.Store.Webhook(q.Context(), q.project.ID, q.PathValue("name"))
	if err != nil {
		return nil, err
	}
	ds, err := s.Store.ListDeliveries(q.Context(), q.project.ID, w.Name, 50)
	return api.WebhookDeliveryList{Items: convert(ds, toDelivery)}, err
}
