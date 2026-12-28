// Package webhook writes the messages for the services chosen by the projects, and sends them.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/egress"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Formats of the messages.
const (
	JSON  = "json"
	Slack = "slack"
)

// KEV is the threshold for the exploited vulnerabilities only; the others are the severities.
const KEV = "kev"

// Errors shown to the users. They never quote the URL, nor an internal address.
var (
	ErrDisabled   = errors.New("this server does not send notifications")
	ErrURL        = errors.New("invalid URL: expected https://host/path, without username and password")
	ErrConnection = errors.New("cannot connect to the host")
	ErrTimeout    = errors.New("the host did not answer in time")
	ErrTLS        = errors.New("the certificate of the host is not valid")
)

// Config of a Sender.
type Config struct {
	Enabled bool
	// AllowedHosts and PrivateHosts are those of egress.Dialer.
	AllowedHosts, PrivateHosts []string
	// RootCAs replaces the certificate authorities of the system.
	RootCAs *x509.CertPool
}

// Sender sends the messages.
type Sender struct {
	cfg    Config
	out    egress.Dialer
	client *http.Client
}

// timeout of a message, connection included.
const timeout = 15 * time.Second

// New creates a Sender.
func New(cfg Config) *Sender {
	s := &Sender{cfg: cfg, out: egress.Dialer{AllowedHosts: cfg.AllowedHosts, PrivateHosts: cfg.PrivateHosts}}
	s.client = &http.Client{
		Timeout: timeout,
		// The answer to a redirect would tell nothing about the message.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: s.out.DialContext, TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs},
			ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: 30 * time.Second},
	}
	return s
}

// Check validates a URL, without connecting, and returns its host.
func (s *Sender) Check(rawURL string) (host string, err error) {
	if !s.cfg.Enabled {
		return "", ErrDisabled
	}
	u, err := url.Parse(rawURL)
	if err != nil || len(rawURL) > 2000 || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return "", ErrURL
	}
	host, ok := egress.Host(u.Host)
	if !ok {
		return "", ErrURL
	}
	if !s.out.Allowed(u.Hostname()) {
		return "", egress.ErrHost
	}
	return host, nil
}

const secretPrefix = "whsec_"

// NewSecret returns a key for the signatures.
func NewSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // it never fails
	return secretPrefix + base64.StdEncoding.EncodeToString(b)
}

// Sign signs a message as in https://www.standardwebhooks.com.
func Sign(secret, id, timestamp string, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, secretPrefix))
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid secret") // the error would quote it
	}
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s.%s.%s", id, timestamp, body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil)), nil
}

// Send delivers a message, signed if there is a secret. Any answer but 2xx is an error.
func (s *Sender) Send(ctx context.Context, rawURL, secret, id string, body []byte, now time.Time) error {
	if _, err := s.Check(rawURL); err != nil { // the configuration may have changed
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return ErrURL
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "chark")
	if secret != "" {
		at := strconv.FormatInt(now.Unix(), 10)
		sig, err := Sign(secret, id, at, body)
		if err != nil {
			return err
		}
		r.Header.Set("Webhook-Id", id)
		r.Header.Set("Webhook-Timestamp", at)
		r.Header.Set("Webhook-Signature", sig)
	}
	res, err := s.client.Do(r)
	if err != nil {
		return explain(err)
	}
	defer res.Body.Close()
	_, _ = io.CopyN(io.Discard, res.Body, 64<<10) // so that the connection can be used again
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the host answered %d %s", res.StatusCode, http.StatusText(res.StatusCode))
	}
	return nil
}

// explain hides the text of the libraries: it has the URL and the internal addresses.
func explain(err error) error {
	for _, e := range []error{egress.ErrHost, egress.ErrNotPublic} {
		if errors.Is(err, e) {
			return e
		}
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return ErrTimeout
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return ErrTLS
	}
	return ErrConnection
}

// ValidThreshold reports whether t is a threshold.
func ValidThreshold(t string) bool { return t == KEV || slices.Contains(model.Severities, t) }

// Filter returns what reaches a threshold and did not before.
func Filter(news []api.WebhookVulnerability, threshold string) []api.WebhookVulnerability {
	reached := func(severity string) bool {
		return threshold != KEV && slices.Index(model.Severities, severity) <= slices.Index(model.Severities, threshold)
	}
	return slices.DeleteFunc(slices.Clone(news), func(v api.WebhookVulnerability) bool {
		switch v.Change {
		case "exploited":
			return false
		case "severity":
			return !reached(v.Severity) || reached(v.PreviousSeverity) || v.Exploited // already told
		}
		return !v.Exploited && !reached(v.Severity)
	})
}

// Limits of what is listed in a message.
const (
	maxListed      = 100
	maxListedSlack = 10
)

// Body writes the message of an event. Total is set here.
func Body(format string, e api.WebhookEvent) ([]byte, error) {
	e.Total = len(e.Vulnerabilities)
	if format == Slack {
		return json.Marshal(map[string]string{"text": text(e)})
	}
	e.Vulnerabilities = append([]api.WebhookVulnerability{}, e.Vulnerabilities[:min(e.Total, maxListed)]...)
	return json.Marshal(e)
}

// escape is for the names, which come from the artifacts: < would open a link or a mention.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\n", " ", "*", "∗", "`", "'").Replace

func text(e api.WebhookEvent) string {
	var b strings.Builder
	if e.Type == api.EventTest {
		fmt.Fprintf(&b, "chark: test message of the project *%s*", escape(e.Project.Name))
		return b.String()
	}
	what := "vulnerabilities"
	if e.Total == 1 {
		what = "vulnerability"
	}
	fmt.Fprintf(&b, "*%s / %s*: %d %s to look at", escape(e.Project.Name), escape(e.Target), e.Total, what)
	for i, v := range e.Vulnerabilities {
		if i == maxListedSlack {
			fmt.Fprintf(&b, "\n… and %d more", e.Total-i)
			break
		}
		fmt.Fprintf(&b, "\n• *%s* %s", escape(v.ID), v.Severity)
		switch {
		case v.Change == "exploited":
			b.WriteString(", now used in attacks")
		case v.Exploited:
			b.WriteString(", used in attacks")
		case v.Change == "severity":
			b.WriteString(", it was " + v.PreviousSeverity)
		}
		fmt.Fprintf(&b, ": %s %s", escape(v.Component), escape(v.Version))
		if len(v.Fixed) > 0 {
			b.WriteString(", fixed in " + escape(strings.Join(v.Fixed, ", ")))
		}
	}
	fmt.Fprintf(&b, "\n`chark diff %s %s`", e.Previous, e.Scan)
	return b.String()
}
