package jobs

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/secrets"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
)

// receiver is the service of somebody else.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	got    []string // path and body
}

func (r *receiver) answer(status int) { r.mu.Lock(); r.status = status; r.mu.Unlock() }
func (r *receiver) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.got
	r.got = nil
	return out
}

// notified is a fixture whose service can send to the receiver.
func notified(t *testing.T) (*fixture, *receiver, *metrics.Metrics) {
	r := &receiver{status: 200}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, q.URL.Path+" "+string(b))
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.Close)
	pool := x509.NewCertPool()
	pool.AddCert(r.Certificate())
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New(func(context.Context) (int, error) { return 0, nil })
	f := setup(t, func(c *Config) {
		c.Metrics, c.Secrets, c.Send = m, box, 20*time.Millisecond
		c.NotifyBy = webhook.Config{Enabled: true, PrivateHosts: []string{"127.0.0.1"}, RootCAs: pool}
	})
	return f, r, m
}

func (f *fixture) hook(name, url, format, threshold string) store.Webhook {
	f.t.Helper()
	b, err := f.svc.SealWebhook(f.project.ID, name, Destination{URL: url})
	if err != nil {
		f.t.Fatal(err)
	}
	w := store.Webhook{ProjectID: f.project.ID, Name: name, Host: "h", Sealed: b, Format: format, Threshold: threshold, UpdatedAt: time.Now()}
	if err := f.st.SetWebhook(context.Background(), w); err != nil {
		f.t.Fatal(err)
	}
	return w
}

// What gets worse is told once, whether a recheck or a scan is the first to see it.
func TestNotifications(t *testing.T) {
	f, r, _ := notified(t)
	ctx, db := context.Background(), f.st.(*postgres.Store)
	f.svc.Vulns = db
	f.hook("app", r.URL+"/json", webhook.JSON, "critical")
	f.hook("chat", r.URL+"/slack", webhook.Slack, "kev")
	srv := vulntest.New(t)
	up := srv.Updater(t, db)
	if err := up.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	scan := func(requirements, options string) store.Scan {
		t.Helper()
		stop := f.start(f.svc) // the messages are sent by the test
		defer stop()
		return f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": requirements}), options).ID, store.Succeeded)
	}
	f.svc.Send = time.Hour
	sent := func(want int) []string {
		t.Helper()
		if err := f.svc.deliver(ctx); err != nil {
			t.Fatal(err)
		}
		got := r.take()
		if len(got) != want {
			t.Fatalf("%d messages, want %d: %q\n%s", len(got), want, got, f.log.String())
		}
		return got
	}
	event := func(msg string) (e api.WebhookEvent) {
		t.Helper()
		body, ok := strings.CutPrefix(msg, "/json ")
		if err := json.Unmarshal([]byte(body), &e); !ok || err != nil {
			t.Fatalf("%s: %v", msg, err)
		}
		return e
	}
	scan("requests==2.31.0\n", "{}")
	sent(0) // the first scan of a target is not news
	first := scan("requests==2.31.0\n", "{}")
	sent(0)
	scan("Django==3.2.0\n", `{"asOf":"2026-12-31T00:00:00Z"}`)
	sent(0) // a question about the past

	second := scan("Django==3.2.0\n", "{}")
	e := event(sent(1)[0])
	if e.Type != api.EventVulnerabilities || e.Project.Slug != "web" || e.Target != "demo" || e.Scan != second.ID || e.Previous != first.ID || e.Recheck ||
		e.Total != 1 || e.Vulnerabilities[0].ID != "CVE-2021-35042" || e.Vulnerabilities[0].Change != "new" || e.Vulnerabilities[0].Cause != "components" {
		t.Errorf("%+v", e)
	}
	srv.Lock()
	srv.Files["/kev.json"] = []byte(`{"dateReleased":"2026-12-21T12:00:00Z","vulnerabilities":[{"cveID":"CVE-2021-35042","dateAdded":"2026-12-21"}]}`)
	srv.Unlock()
	if err := up.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.recheck(ctx); err != nil {
		t.Fatal(err)
	}
	got := sent(2)
	if strings.HasPrefix(got[0], "/slack") {
		got[0], got[1] = got[1], got[0]
	}
	e = event(got[0])
	if !e.Recheck || e.Previous != second.ID || e.Scan == second.ID || e.Total != 1 || e.Vulnerabilities[0].Change != "exploited" {
		t.Errorf("%+v", e)
	}
	if !strings.Contains(got[1], "now used in attacks") {
		t.Errorf("slack: %s", got[1])
	}
	scan("Django==3.2.0\n", "{}")
	sent(0) // already told
}

func TestDeliveryRetries(t *testing.T) {
	f, r, m := notified(t)
	ctx, now := context.Background(), time.Now().Truncate(time.Microsecond)
	f.svc.now = func() time.Time { return now }
	f.hook("app", r.URL+"/json", webhook.JSON, "high")
	add := func(id string) {
		t.Helper()
		if err := f.st.AddDelivery(ctx, store.Delivery{ID: id, ProjectID: f.project.ID, Webhook: "app", Body: []byte("{}"), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	step := func(messages int) store.Delivery {
		t.Helper()
		if err := f.svc.deliver(ctx); err != nil {
			t.Fatal(err)
		}
		if got := r.take(); len(got) != messages {
			t.Fatalf("%d messages, want %d", len(got), messages)
		}
		l, err := f.st.ListDeliveries(ctx, f.project.ID, "app", 1)
		if err != nil || len(l) != 1 {
			t.Fatal(l, err)
		}
		return l[0]
	}
	add("a")
	r.answer(503)
	for i, wait := range retries {
		if d := step(1); d.EndedAt != nil || !d.NextAt.Equal(now.Add(wait)) || d.Attempts != i+1 || !strings.Contains(d.Error, "503") {
			t.Fatalf("attempt %d: %+v", i+1, d)
		}
		step(0) // not yet
		now = now.Add(wait)
	}
	if d := step(1); d.EndedAt == nil || d.NextAt != nil || !strings.Contains(d.Error, "503") {
		t.Errorf("last attempt: %+v", d)
	}
	now = now.Add(24 * time.Hour)
	step(0)
	add("b")
	step(1)
	r.answer(204)
	now = now.Add(time.Minute)
	if d := step(1); d.EndedAt == nil || d.Error != "" || d.Attempts != 2 {
		t.Errorf("delivered: %+v", d)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, l := range []string{`{outcome="delivered"} 1`, `{outcome="failed"} 1`, `{outcome="retried"} 7`} {
		if !strings.Contains(w.Body.String(), "chark_webhook_deliveries_total"+l+"\n") {
			t.Errorf("no %s", l)
		}
	}
	// Without the right key nothing can be sent, and the reason is there to read.
	add("c")
	box := f.svc.Secrets
	f.svc.Secrets = nil
	if d := step(0); !strings.Contains(d.Error, "secrets_key_file") {
		t.Errorf("no key: %+v", d)
	}
	f.svc.Secrets, _ = secrets.New([]byte(strings.Repeat("x", 32)))
	now = now.Add(time.Minute)
	if d := step(0); !strings.Contains(d.Error, "decrypted") {
		t.Errorf("another key: %+v", d)
	}
	f.svc.Secrets = box
	now = now.Add(keepDelivery + time.Hour)
	if err := f.svc.forget(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.st.ListDeliveries(ctx, f.project.ID, "app", 10); len(l) != 1 || l[0].ID != "c" {
		t.Errorf("after a month: %+v", l)
	}
}

// The service sends by itself. A previous result that cannot be read does not spoil the scan.
func TestDeliveryLoop(t *testing.T) {
	f, r, _ := notified(t)
	ctx, db := context.Background(), f.st.(*postgres.Store)
	f.svc.Vulns = db
	w := f.hook("app", r.URL+"/json", webhook.JSON, "high")
	broken := f.add(store.Scan{Kind: store.KindFile, Name: "x", Upload: "x"})
	if _, err := db.ClaimScan(ctx, "l", time.Now().Add(time.Minute), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := db.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("not gzip"),
		Deliveries: []store.Delivery{{ID: "d", ProjectID: f.project.ID, Webhook: "app", Body: []byte("{}"), CreatedAt: time.Now()}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.start(f.svc)
	f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": "Django==3.2.0\n"}), "{}").ID, store.Succeeded)
	if !strings.Contains(f.log.String(), "comparing a scan with the previous one") {
		t.Errorf("after %s:\n%s", broken.ID, f.log.String())
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if got := r.take(); len(got) == 1 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("not sent\n%s", f.log.String())
		}
	}
	if err := f.svc.TestWebhook(ctx, f.project, w); err != nil {
		t.Fatal(err)
	}
	if got := r.take(); len(got) != 1 || !strings.Contains(got[0], `"type":"test"`) {
		t.Errorf("%q", got)
	}
}
