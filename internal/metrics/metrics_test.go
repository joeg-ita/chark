package metrics

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func text(m *Metrics) string {
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Body.String()
}

func has(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+out, "\n"+l+"\n") {
			t.Errorf("no line %q in:\n%s", l, out)
		}
	}
}

func TestMetrics(t *testing.T) {
	var err error
	m := New(func(context.Context) (int, error) { return 7, err })
	m.Request("GET /api/v1/projects/{project}", 200, 5*time.Millisecond) // a bound belongs to its bucket
	m.Request("GET /api/v1/projects/{project}", 200, 300*time.Millisecond)
	m.Request("GET /api/v1/projects/{project}", 404, 2*time.Minute)
	m.Request("", 404, time.Millisecond)
	done := m.ScanStarted("git")
	lost := m.ScanStarted("file")
	has(t, text(m), "chark_scans_running 2")
	done("succeeded")
	lost("")
	m.ScansExpired(3)
	m.Rechecked("changed")
	m.WebhookSent("delivered")
	out := text(m)
	const route = `method="GET",route="/api/v1/projects/{project}"`
	has(t, out,
		"# TYPE chark_http_requests_total counter",
		"chark_http_requests_total{"+route+`,status="200"} 2`,
		"chark_http_requests_total{"+route+`,status="404"} 1`,
		`chark_http_requests_total{method="other",route="other",status="404"} 1`,
		"chark_http_request_duration_seconds_bucket{"+route+`,le="0.005"} 1`,
		"chark_http_request_duration_seconds_bucket{"+route+`,le="0.5"} 2`,
		"chark_http_request_duration_seconds_bucket{"+route+`,le="60"} 2`,
		"chark_http_request_duration_seconds_bucket{"+route+`,le="+Inf"} 3`,
		"chark_http_request_duration_seconds_sum{"+route+"} 120.305",
		"chark_http_request_duration_seconds_count{"+route+"} 3",
		`chark_scans_total{kind="git",status="succeeded"} 1`,
		`chark_scan_duration_seconds_count{kind="git"} 1`,
		"chark_scans_running 0", `chark_rechecks_total{outcome="changed"} 1`, `chark_webhook_deliveries_total{outcome="delivered"} 1`, "chark_scans_expired_total 3", "chark_scans_queued 7", "chark_database_up 1")
	if strings.Contains(out, `kind="file"`) {
		t.Error("a scan that did not end was counted")
	}
	err = errors.New("no database")
	out = text(m)
	has(t, out, "chark_database_up 0")
	if strings.Contains(out, "chark_scans_queued") {
		t.Error("unknown queue reported")
	}
}

func TestNil(t *testing.T) {
	var m *Metrics
	m.Request("GET /", 200, 0)
	m.ScanStarted("git")("failed")
	m.ScansExpired(1)
}
