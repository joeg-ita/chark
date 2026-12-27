package java

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// defaultCentral is the search of Maven Central.
const defaultCentral = "https://central.sonatype.com/solrsearch/select"

// artifact is a coordinate of a Maven repository.
type artifact struct {
	Group   string `json:"g"`
	Name    string `json:"a"`
	Version string `json:"v"`
}

// central asks a Maven index which artifact has a SHA-1. Only the hash is sent.
type central struct {
	url    string
	client *http.Client
	slots  chan struct{}
	// down is set by the first failure: one warning, and the scan does not wait again.
	down atomic.Bool
}

func newCentral(rawURL string) (*central, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("central_url must be an http or https URL")
	}
	return &central{url: rawURL, client: &http.Client{Timeout: 10 * time.Second}, slots: make(chan struct{}, 4)}, nil
}

// answers are shared by the scans of a server: the same libraries are everywhere.
var answers = struct {
	sync.Mutex
	m map[string]answer
}{m: map[string]answer{}}

type answer struct {
	found []artifact
	until time.Time
}

const (
	maxAnswers = 100_000
	answerTTL  = 24 * time.Hour // what is missing today may be published tomorrow
)

// lookup returns the artifacts with a SHA-1, which can be more than one.
func (c *central) lookup(ctx context.Context, sha1 string) ([]artifact, error) {
	if c.down.Load() {
		return nil, nil
	}
	key := c.url + " " + sha1
	answers.Lock()
	a, ok := answers.m[key]
	answers.Unlock()
	if ok && time.Now().Before(a.until) {
		return a.found, nil
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if c.down.Load() {
		return nil, nil
	}
	found, err := c.ask(ctx, sha1)
	if err != nil {
		if c.down.Swap(true) || ctx.Err() != nil {
			return nil, nil
		}
		return nil, fmt.Errorf("the Maven index does not answer, the archives without metadata are not looked up: %w", err)
	}
	answers.Lock()
	defer answers.Unlock()
	if len(answers.m) >= maxAnswers {
		clear(answers.m)
	}
	answers.m[key] = answer{found, time.Now().Add(answerTTL)}
	return found, nil
}

func (c *central) ask(ctx context.Context, sha1 string) ([]artifact, error) {
	q := url.Values{"q": {`1:"` + sha1 + `"`}, "rows": {"20"}, "wt": {"json"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "chark")
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // without the URL, which may hold a password
			err = ue.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	var doc struct {
		Response *struct {
			Docs []artifact `json:"docs"`
		} `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Response == nil {
		return nil, errors.New("unexpected answer")
	}
	return doc.Response.Docs, nil
}

// choose returns the artifact to believe among those with the same content: the only one, or
// the only one that agrees with the name of the file. The index has wrong entries too.
func choose(found []artifact, stem string) *artifact {
	var ok []artifact
	for _, a := range found {
		if a.Group != "" && a.Name != "" && a.Version != "" {
			ok = append(ok, a)
		}
	}
	if len(ok) == 1 {
		return &ok[0]
	}
	for _, same := range []func(artifact) bool{
		func(a artifact) bool { return a.Name+"-"+a.Version == stem },
		func(a artifact) bool { return a.Name == stem || strings.HasPrefix(stem, a.Name+"-") },
	} {
		var match []artifact
		for _, a := range ok {
			if same(a) {
				match = append(match, a)
			}
		}
		if len(match) == 1 {
			return &match[0]
		}
	}
	return nil
}
