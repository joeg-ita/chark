package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/secrets"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestWebhooks(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	f.user("root", authz.SystemAdmin)
	root := f.login("root")
	const hooks = "/api/v1/projects/web/webhooks"
	set := func(body string) api.Webhook {
		t.Helper()
		return call[api.Webhook](f, root, "PUT", hooks+"/app", body, 200)
	}
	stored := func() (url, secret string) {
		t.Helper()
		w, err := f.store.Webhook(ctx, p.ID, "app")
		if err != nil {
			t.Fatal(err)
		}
		d, err := f.srv.Jobs.OpenWebhook(w)
		if err != nil || strings.Contains(string(w.Sealed), "hunter2") {
			t.Fatal(err)
		}
		return d.URL, d.Secret
	}
	w := set(`{"url":"https://Hooks.example.com/hunter2"}`)
	if w.Host != "hooks.example.com" || w.Format != "json" || w.Threshold != "high" || w.CreatedBy != "root" || !strings.HasPrefix(w.Secret, "whsec_") {
		t.Errorf("%+v", w)
	}
	first := w.Secret
	// What is not given stays.
	if w = set(`{"threshold":"kev"}`); w.Secret != "" || w.Threshold != "kev" || w.Host != "hooks.example.com" {
		t.Errorf("%+v", w)
	}
	if u, s := stored(); u != "https://Hooks.example.com/hunter2" || s != first {
		t.Errorf("%s, %s", u, s)
	}
	if w = set(`{"newSecret":true,"url":"https://127.0.0.1:1/x"}`); w.Secret == "" || w.Secret == first || w.Host != "127.0.0.1:1" || w.Threshold != "kev" {
		t.Errorf("%+v", w)
	}
	if w = set(`{"format":"slack"}`); w.Secret != "" {
		t.Errorf("%+v", w)
	}
	if _, s := stored(); s != "" {
		t.Error("a secret that nobody has")
	}
	if w = set(`{"format":"json"}`); w.Secret == "" {
		t.Errorf("%+v", w)
	}
	if out := send(f.srv, root, "GET", hooks, "").Body.String(); strings.Contains(out, "whsec_") || strings.Contains(out, "/x") {
		t.Errorf("the list shows a secret: %s", out)
	}

	// 127.0.0.1 is not public: nothing leaves the server.
	if r := call[api.WebhookTest](f, root, "POST", hooks+"/app/test", "", 200); r.Delivered || !strings.Contains(r.Error, "public address") {
		t.Errorf("%+v", r)
	}
	ev, err := f.store.ListAudit(ctx, p.ID, 0, 2)
	if err != nil || len(ev) != 2 || ev[0].Action != "webhook.test" || ev[0].Outcome != store.OutcomeFailure || ev[1].Details["threshold"] != "kev" {
		t.Errorf("audit: %+v, %v", ev, err)
	}

	now := time.Now()
	for i, d := range []store.Delivery{{EndedAt: &now}, {EndedAt: &now, Error: "500"}, {}} {
		d.ID, d.ProjectID, d.Webhook, d.Body, d.CreatedAt = fmt.Sprint(i), p.ID, "app", []byte("{}"), now
		if err := f.store.AddDelivery(ctx, d); err != nil {
			t.Fatal(err)
		}
		if d.EndedAt != nil {
			if err := f.store.FinishDelivery(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	l := call[api.WebhookDeliveryList](f, root, "GET", hooks+"/app/deliveries", "", 200).Items
	if len(l) != 3 || l[0].Status != "waiting" || l[0].NextAt == nil || l[1].Status != "failed" || l[1].Error != "500" || l[2].Status != "delivered" {
		t.Errorf("%+v", l)
	}

	for _, body := range []string{`{}`, `{"url":"http://a.example/"}`, `{"url":"https://u:hunter2@a.example/"}`, `{"url":"https://a.example/","format":"xml"}`,
		`{"url":"https://a.example/","threshold":"urgent"}`, `{"link":"x"}`} {
		f.refused(root, "PUT", hooks+"/new", body, 400, "invalid_request")
	}
	f.refused(root, "PUT", hooks+"/A%20b", `{"url":"https://a.example/"}`, 400, "invalid_request")
	for _, c := range [][2]string{{"DELETE", ""}, {"POST", "/test"}, {"GET", "/deliveries"}} {
		f.refused(root, c[0], hooks+"/none"+c[1], "", 404, "not_found")
	}
	for i := range maxWebhooks - 1 {
		call[api.Webhook](f, root, "PUT", fmt.Sprint(hooks, "/h", i), `{"url":"https://a.example/"}`, 200)
	}
	f.refused(root, "PUT", hooks+"/more", `{"url":"https://a.example/"}`, 400, "invalid_request")

	// With another key the old address is lost, but it can be given again.
	f.srv.Jobs.Secrets, _ = secrets.New([]byte(strings.Repeat("x", 32)))
	f.refused(root, "PUT", hooks+"/app", `{"threshold":"low"}`, 409, "conflict")
	if w = set(`{"url":"https://a.example/"}`); w.Secret == "" || w.Host != "a.example" {
		t.Errorf("%+v", w)
	}
	f.srv.Jobs.Secrets = nil
	f.refused(root, "PUT", hooks+"/app", `{"url":"https://a.example/"}`, 409, "not_configured")
	f.srv = newServer(t, f.store, &f.log)
	f.srv.Jobs.Webhooks = webhook.New(webhook.Config{})
	f.refused(root, "PUT", hooks+"/h1", `{"url":"https://a.example/"}`, 409, "not_configured")
	if w := send(f.srv, root, "DELETE", hooks+"/app", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
}
