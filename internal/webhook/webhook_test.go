package webhook

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/egress"
	"github.com/joeg-ita/chark/pkg/api"
)

// The example of the specification.
func TestSign(t *testing.T) {
	got, err := Sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want || err != nil {
		t.Errorf("%s, %v", got, err)
	}
	for _, s := range []string{"whsec_", "whsec_hunter2!"} {
		if _, err := Sign(s, "a", "1", nil); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", s, err)
		}
	}
	if a, b := NewSecret(), NewSecret(); a == b || !strings.HasPrefix(a, "whsec_") || len(a) != 50 {
		t.Errorf("secrets: %s, %s", a, b)
	}
}

func TestSend(t *testing.T) {
	var got *http.Request
	var body []byte
	status := http.StatusNoContent
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	})
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	local := Config{Enabled: true, PrivateHosts: []string{"127.0.0.1"}, RootCAs: pool}
	s, ctx, now := New(local), context.Background(), time.Unix(1700000000, 0)
	secret := NewSecret()
	if err := s.Send(ctx, srv.URL+"/hook?token=x", secret, "id1", []byte(`{"a":1}`), now); err != nil {
		t.Fatal(err)
	}
	want, _ := Sign(secret, "id1", "1700000000", []byte(`{"a":1}`))
	if got.Method != "POST" || got.URL.String() != "/hook?token=x" || string(body) != `{"a":1}` || got.Header.Get("Content-Type") != "application/json" ||
		got.Header.Get("Webhook-Id") != "id1" || got.Header.Get("Webhook-Timestamp") != "1700000000" || got.Header.Get("Webhook-Signature") != want {
		t.Errorf("%s %s %v %s", got.Method, got.URL, got.Header, body)
	}
	if err := s.Send(ctx, srv.URL, "", "id2", nil, now); err != nil || got.Header.Get("Webhook-Signature") != "" {
		t.Errorf("without a secret: %v, %v", err, got.Header)
	}
	if err := s.Send(ctx, srv.URL, "whsec_", "id2", nil, now); err == nil {
		t.Error("sent without the signature")
	}
	for code, text := range map[int]string{500: "500 Internal Server Error", 404: "404 Not Found", 302: "302 Found"} {
		status = code
		if err := s.Send(ctx, srv.URL+"/hook", "", "id", nil, now); err == nil || !strings.Contains(err.Error(), text) || got.URL.Path != "/hook" {
			t.Errorf("%d: %v, asked %s", code, err, got.URL)
		}
	}

	private, untrusted := local, local
	private.PrivateHosts, untrusted.RootCAs = nil, nil
	limited := local
	limited.AllowedHosts = []string{"example.com"}
	canceled, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	for name, c := range map[string]struct {
		cfg  Config
		ctx  context.Context
		url  string
		want error
	}{
		"private address": {private, ctx, srv.URL, egress.ErrNotPublic},
		"its name":        {local, ctx, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), egress.ErrNotPublic},
		"certificate":     {untrusted, ctx, srv.URL, ErrTLS},
		"closed port":     {local, ctx, "https://127.0.0.1:1/secret", ErrConnection},
		"timeout":         {local, canceled, srv.URL, ErrTimeout},
		"not allowed":     {limited, ctx, srv.URL, egress.ErrHost},
		"turned off":      {Config{}, ctx, srv.URL, ErrDisabled},
	} {
		if err := New(c.cfg).Send(c.ctx, c.url, "", "id", nil, now); err != c.want { // exactly: nothing around it
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	s := New(Config{Enabled: true})
	for url, want := range map[string]string{"https://Hooks.Example.com/a?b=c": "hooks.example.com", "https://h.example:8443": "h.example:8443"} {
		if got, err := s.Check(url); got != want || err != nil {
			t.Errorf("%s: %q, %v", url, got, err)
		}
	}
	for _, url := range []string{"", "http://h.example/a", "https://u:hunter2@h.example/", "https://h.example/#a", "https:///a", "https://[::1]/", "https://hunter2 %zz",
		"https://h.example/" + strings.Repeat("a", 2000)} {
		if _, err := s.Check(url); err != ErrURL {
			t.Errorf("%s: %v", url, err)
		}
	}
}

func TestFilter(t *testing.T) {
	news := []api.WebhookVulnerability{
		{ID: "critical", Change: "new", Severity: "critical"}, {ID: "medium", Change: "new", Severity: "medium"}, {ID: "unknown", Change: "new", Severity: "unknown"},
		{ID: "used", Change: "new", Severity: "low", Exploited: true}, {ID: "now used", Change: "exploited", Severity: "low", Exploited: true},
		{ID: "raised", Change: "severity", Severity: "critical", PreviousSeverity: "unknown"},
		{ID: "was enough", Change: "severity", Severity: "critical", PreviousSeverity: "high"},
		{ID: "told when used", Change: "severity", Severity: "critical", PreviousSeverity: "low", Exploited: true},
	}
	for threshold, want := range map[string][]string{
		"kev":      {"used", "now used"},
		"critical": {"critical", "used", "now used", "raised", "was enough"},
		"high":     {"critical", "used", "now used", "raised"},
		"medium":   {"critical", "medium", "used", "now used", "raised"},
		"unknown":  {"critical", "medium", "unknown", "used", "now used"},
	} {
		var got []string
		for _, v := range Filter(news, threshold) {
			got = append(got, v.ID)
		}
		if !ValidThreshold(threshold) || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", threshold, got)
		}
	}
	if ValidThreshold("") || ValidThreshold("urgent") {
		t.Error("unknown thresholds")
	}
}

func TestBody(t *testing.T) {
	e := api.WebhookEvent{ID: "1", Type: api.EventVulnerabilities, Project: api.WebhookProject{Slug: "web", Name: "Web <!channel>"}, Target: "shop", Scan: "NEW", Previous: "OLD",
		Vulnerabilities: []api.WebhookVulnerability{
			{Change: "exploited", ID: "CVE-1", Severity: "high", Exploited: true, Component: "a", Version: "1", Fixed: []string{"2", "3"}},
			{Change: "new", ID: "CVE-2", Severity: "low", Exploited: true, Component: "b", Version: "1"},
			{Change: "severity", ID: "CVE-3", Severity: "high", PreviousSeverity: "unknown", Component: "<https://evil|x>", Version: "1"}}}
	slack := func(e api.WebhookEvent) string {
		t.Helper()
		b, err := Body(Slack, e)
		var m map[string]string
		if err := errors.Join(err, json.Unmarshal(b, &m)); err != nil || len(m) != 1 {
			t.Fatalf("%s, %v", b, err)
		}
		return m["text"]
	}
	if got, want := slack(e), "*Web &lt;!channel&gt; / shop*: 3 vulnerabilities to look at\n"+
		"• *CVE-1* high, now used in attacks: a 1, fixed in 2, 3\n• *CVE-2* low, used in attacks: b 1\n"+
		"• *CVE-3* high, it was unknown: &lt;https://evil|x&gt; 1\n`chark diff OLD NEW`"; got != want {
		t.Errorf("text:\n%s", got)
	}
	one := e
	one.Vulnerabilities = e.Vulnerabilities[:1]
	if got := slack(one); !strings.Contains(got, ": 1 vulnerability to") {
		t.Error(got)
	}
	for i := range 150 {
		e.Vulnerabilities = append(e.Vulnerabilities, api.WebhookVulnerability{Change: "new", ID: fmt.Sprint("CVE-", i)})
	}
	if got := slack(e); !strings.Contains(got, "\n… and 143 more\n") {
		t.Error(got)
	}
	read := func(e api.WebhookEvent) (out api.WebhookEvent) {
		t.Helper()
		b, err := Body(JSON, e)
		if err := errors.Join(err, json.Unmarshal(b, &out)); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := read(e); got.Total != 153 || len(got.Vulnerabilities) != 100 || got.Project != e.Project || got.Scan != "NEW" {
		t.Errorf("%+v", got)
	}
	test := api.WebhookEvent{Type: api.EventTest, Project: e.Project}
	if got := read(test); got.Vulnerabilities == nil || got.Total != 0 {
		t.Errorf("%+v", got)
	}
	if got := slack(test); !strings.Contains(got, "test message") {
		t.Error(got)
	}
}
