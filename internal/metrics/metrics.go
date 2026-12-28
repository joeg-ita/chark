// Package metrics counts what the server does and writes it in the text format of Prometheus.
// The labels never hold names of projects, users or targets.
package metrics

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joeg-ita/chark/internal/version"
)

var (
	httpBuckets = []float64{.005, .025, .1, .5, 2.5, 10, 60}
	scanBuckets = []float64{1, 5, 15, 60, 300, 900, 1800, 3600}
)

type histogram struct {
	buckets []uint64 // not cumulative
	count   uint64
	sum     float64
}

func (h *histogram) add(bounds []float64, v float64) {
	if h.buckets == nil {
		h.buckets = make([]uint64, len(bounds))
	}
	if i, _ := slices.BinarySearch(bounds, v); i < len(bounds) {
		h.buckets[i]++
	}
	h.count++
	h.sum += v
}

// Metrics of a server. A nil *Metrics can be used, and does nothing.
type Metrics struct {
	// Queued returns the number of scans waiting, for all the servers of the database.
	Queued func(context.Context) (int, error)

	mu       sync.Mutex
	requests map[string]uint64 // by labels
	latency  map[string]*histogram
	scans    map[string]uint64
	duration map[string]*histogram
	running  int
	expired  uint64
	rechecks map[string]uint64
	webhooks map[string]uint64
}

// New returns empty metrics.
func New(queued func(context.Context) (int, error)) *Metrics {
	return &Metrics{Queued: queued, requests: map[string]uint64{}, latency: map[string]*histogram{}, scans: map[string]uint64{}, duration: map[string]*histogram{}, rechecks: map[string]uint64{}, webhooks: map[string]uint64{}}
}

// labels alternates names and values.
func labels(kv ...string) string {
	var b strings.Builder
	for i := 0; i < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[i] + "=" + strconv.Quote(kv[i+1]))
	}
	return b.String()
}

func observe(m map[string]*histogram, key string, bounds []float64, d time.Duration) {
	h := m[key]
	if h == nil {
		h = &histogram{}
		m[key] = h
	}
	h.add(bounds, d.Seconds())
}

// Request records an answer. pattern is that of the route ("GET /path/{x}"), "" if no route
// matches: a path or a method chosen by the caller would create any number of series.
func (m *Metrics) Request(pattern string, status int, d time.Duration) {
	if m == nil {
		return
	}
	method, route, ok := strings.Cut(pattern, " ")
	if !ok {
		method, route = "other", "other"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[labels("method", method, "route", route, "status", strconv.Itoa(status))]++
	observe(m.latency, labels("method", method, "route", route), httpBuckets, d)
}

// ScanStarted records that a worker of this server took a scan. The function returned is
// called when it leaves it, with the final status or "" if there is none.
func (m *Metrics) ScanStarted(kind string) (done func(status string)) {
	if m == nil {
		return func(string) {}
	}
	start := time.Now()
	m.mu.Lock()
	m.running++
	m.mu.Unlock()
	return func(status string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running--
		if status != "" {
			m.scans[labels("kind", kind, "status", status)]++
			observe(m.duration, labels("kind", kind), scanBuckets, time.Since(start))
		}
	}
}

// ScansExpired records the scans deleted because of their age.
func (m *Metrics) ScansExpired(n int) {
	if m != nil {
		m.mu.Lock()
		m.expired += uint64(n)
		m.mu.Unlock()
	}
}

// Rechecked records that a result was compared with new vulnerability data: changed, unchanged
// or failed.
func (m *Metrics) Rechecked(outcome string) {
	if m != nil {
		m.mu.Lock()
		m.rechecks[labels("outcome", outcome)]++
		m.mu.Unlock()
	}
}

// WebhookSent records an attempt to deliver a message: delivered, retried or failed.
func (m *Metrics) WebhookSent(outcome string) {
	if m != nil {
		m.mu.Lock()
		m.webhooks[labels("outcome", outcome)]++
		m.mu.Unlock()
	}
}

// ServeHTTP implements http.Handler.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	queued, err := m.Queued(ctx)
	var b bytes.Buffer
	m.write(&b, queued, err == nil)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(b.Bytes()) // the client may be gone
}

func (m *Metrics) write(w io.Writer, queued int, db bool) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	head := func(name, kind, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	gauge := func(name, help string, v uint64) {
		head(name, "gauge", help)
		fmt.Fprintf(w, "%s %d\n", name, v)
	}
	counters := func(name, help string, values map[string]uint64) {
		head(name, "counter", help)
		for _, l := range slices.Sorted(maps.Keys(values)) {
			fmt.Fprintf(w, "%s{%s} %d\n", name, l, values[l])
		}
	}
	histograms := func(name, help string, bounds []float64, values map[string]*histogram) {
		head(name, "histogram", help)
		for _, l := range slices.Sorted(maps.Keys(values)) {
			h, sum := values[l], uint64(0)
			for i, le := range bounds {
				sum += h.buckets[i]
				fmt.Fprintf(w, "%s_bucket{%s,le=\"%g\"} %d\n", name, l, le, sum)
			}
			fmt.Fprintf(w, "%s_bucket{%s,le=\"+Inf\"} %d\n%s_sum{%s} %g\n%s_count{%s} %d\n", name, l, h.count, name, l, h.sum, name, l, h.count)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	head("chark_build_info", "gauge", "Version of the server.")
	fmt.Fprintf(w, "chark_build_info{%s} 1\n", labels("version", version.Version, "go", runtime.Version()))
	counters("chark_http_requests_total", "Requests answered.", m.requests)
	histograms("chark_http_request_duration_seconds", "Duration of the requests, body included.", httpBuckets, m.latency)
	counters("chark_scans_total", "Scans ended on this server.", m.scans)
	histograms("chark_scan_duration_seconds", "Duration of the scans, clone included.", scanBuckets, m.duration)
	gauge("chark_scans_running", "Scans in progress on this server.", uint64(m.running))
	head("chark_scans_expired_total", "counter", "Scans deleted by this server because of their age.")
	fmt.Fprintf(w, "chark_scans_expired_total %d\n", m.expired)
	counters("chark_rechecks_total", "Results compared by this server with new vulnerability data.", m.rechecks)
	counters("chark_webhook_deliveries_total", "Attempts of this server to deliver a message to a webhook.", m.webhooks)
	up := uint64(0)
	if db { // without an answer the queue is unknown, not empty
		up = 1
		gauge("chark_scans_queued", "Scans waiting, for all the servers of the database.", uint64(queued))
	}
	gauge("chark_database_up", "Whether the database answers.", up)
	gauge("chark_goroutines", "Goroutines.", uint64(runtime.NumGoroutine()))
	gauge("chark_memory_bytes", "Memory obtained from the system.", mem.Sys)
}
