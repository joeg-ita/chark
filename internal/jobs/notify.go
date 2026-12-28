package jobs

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"github.com/joeg-ita/chark/internal/diff"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Destination is the part of a webhook that is encrypted.
type Destination struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"` // of the signature, "" if there is none
}

func webhookContext(projectID, name string) string { return "webhook " + projectID + " " + name }

var errNoKey = errors.New("the server has no secrets_key_file to read the webhook")

// SealWebhook encrypts the destination of a webhook. Secrets must not be nil.
func (s *Service) SealWebhook(projectID, name string, d Destination) ([]byte, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return s.Secrets.Seal(string(b), webhookContext(projectID, name)), nil
}

// OpenWebhook decrypts the destination of a webhook.
func (s *Service) OpenWebhook(w store.Webhook) (d Destination, err error) {
	if s.Secrets == nil {
		return d, errNoKey
	}
	b, err := s.Secrets.Open(w.Sealed, webhookContext(w.ProjectID, w.Name))
	if err != nil {
		return d, err
	}
	return d, json.Unmarshal([]byte(b), &d)
}

// TestWebhook sends a trial message at once. The error is for the users.
func (s *Service) TestWebhook(ctx context.Context, p store.Project, w store.Webhook) error {
	d, err := s.OpenWebhook(w)
	if err != nil {
		return err
	}
	id := rand.Text()
	body, err := webhook.Body(w.Format, api.WebhookEvent{ID: id, Type: api.EventTest, At: s.now().UTC(), Project: api.WebhookProject{Slug: p.Slug, Name: p.Name}})
	if err != nil {
		return err
	}
	return s.Webhooks.Send(ctx, d.URL, d.Secret, id, body, s.now())
}

// messages writes what to tell the webhooks of a project about a scan, compared with the
// previous one of the target.
func (s *Service) messages(ctx context.Context, st store.Store, hooks []store.Webhook, sc store.Scan, previous string, from, to *model.Scan) ([]store.Delivery, error) {
	news := diff.News(from, to)
	if len(news) == 0 || len(hooks) == 0 {
		return nil, nil
	}
	p, err := st.Project(ctx, sc.ProjectID)
	if err != nil {
		return nil, err
	}
	var out []store.Delivery
	for _, w := range hooks {
		vs := webhook.Filter(news, w.Threshold)
		if len(vs) == 0 {
			continue
		}
		d := store.Delivery{ID: rand.Text(), ProjectID: p.ID, Webhook: w.Name, CreatedAt: s.now()}
		d.Body, err = webhook.Body(w.Format, api.WebhookEvent{ID: d.ID, Type: api.EventVulnerabilities, At: d.CreatedAt.UTC(), Project: api.WebhookProject{Slug: p.Slug, Name: p.Name},
			Target: sc.Target, Scan: sc.ID, Previous: previous, Recheck: sc.RecheckOf != "", Vulnerabilities: vs})
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// news compares a scan that is about to end with the previous one of its target. The data may
// have been updated before the scan: nobody else would tell what it finds.
func (s *Service) news(ctx context.Context, sc store.Scan, scan *model.Scan) ([]store.Delivery, error) {
	if !s.NotifyBy.Enabled {
		return nil, nil
	}
	hooks, err := s.store.ListWebhooks(ctx, sc.ProjectID)
	if err != nil || len(hooks) == 0 {
		return nil, err
	}
	prev, err := s.store.PreviousScan(ctx, sc.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil // the first one: everything would be new
	}
	if err != nil {
		return nil, err
	}
	b, err := s.store.ScanResult(ctx, prev.ID)
	if err != nil {
		return nil, err
	}
	old, err := decode(b)
	if err != nil {
		return nil, err
	}
	return s.messages(ctx, s.store, hooks, sc, prev.ID, old, scan)
}

// retries are the waits after each failed attempt: about a day in all.
var retries = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour, 12 * time.Hour}

const (
	// senders is how many messages a server sends at once: a slow host must not stop the others.
	senders = 4
	// deliveryLease is longer than an attempt: after it another server tries again.
	deliveryLease = 2 * time.Minute
	keepDelivery  = 30 * 24 * time.Hour
)

// deliver sends the messages that are waiting.
func (s *Service) deliver(ctx context.Context) error {
	for ctx.Err() == nil {
		d, err := s.store.ClaimDelivery(ctx, s.now().Add(deliveryLease), s.now())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		err = s.send(ctx, d)
		if ctx.Err() != nil {
			break // the server is stopping: it will be sent when the lease ends
		}
		now, outcome := s.now(), "delivered"
		d.NextAt, d.Error = nil, ""
		switch {
		case err == nil:
			d.EndedAt = &now
		case d.Attempts > len(retries):
			d.EndedAt, d.Error, outcome = &now, err.Error(), "failed"
		default:
			next := now.Add(retries[d.Attempts-1])
			d.NextAt, d.Error, outcome = &next, err.Error(), "retried"
		}
		if ferr := s.store.FinishDelivery(ctx, d); ferr != nil && !errors.Is(ferr, store.ErrNotFound) { // removed meanwhile
			return ferr
		}
		s.Metrics.WebhookSent(outcome)
		if err != nil {
			s.logger.Warn("sending to a webhook", "project", d.ProjectID, "webhook", d.Webhook, "delivery", d.ID, "attempt", d.Attempts, "outcome", outcome, "error", err)
		}
	}
	return ctx.Err()
}

func (s *Service) send(ctx context.Context, d store.Delivery) error {
	w, err := s.store.Webhook(ctx, d.ProjectID, d.Webhook)
	if err != nil {
		return errors.New("the server could not read the webhook")
	}
	to, err := s.OpenWebhook(w)
	if err != nil {
		return err
	}
	return s.Webhooks.Send(ctx, to.URL, to.Secret, d.ID, d.Body, s.now())
}

// forget deletes the old deliveries.
func (s *Service) forget(ctx context.Context) error {
	return s.store.DeleteOldDeliveries(ctx, s.now().Add(-keepDelivery))
}
