package java

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/joeg-ita/chark/pkg/model"
)

// defaultRepository is Maven Central.
const defaultRepository = "https://repo1.maven.org/maven2"

// maxTransitive limits the dependencies of one project.
const maxTransitive = 5000

// repository downloads the pom.xml of the published artifacts. It learns what is asked: their
// names, and nothing of the target.
type repository struct {
	url    string
	client *http.Client
	slots  chan struct{}
	// down is set by the first failure: one warning, and the scan does not wait again.
	down   atomic.Bool
	failed atomic.Pointer[error]
}

func newRepository(rawURL string) (*repository, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("repository_url must be an http or https URL")
	}
	return &repository{url: strings.TrimRight(rawURL, "/"), client: &http.Client{Timeout: 20 * time.Second}, slots: make(chan struct{}, 8)}, nil
}

// published are shared by the scans of a server. A published version never changes, so only
// what was missing is asked again.
var published = struct {
	sync.Mutex
	m map[string]publishedPOM
}{m: map[string]publishedPOM{}}

type publishedPOM struct {
	pom   *pomXML // nil if it is not there
	until time.Time
}

const maxPublished = 20_000

var coordinateRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]*$`)

// pom returns that of an artifact, nil if it cannot be had.
func (r *repository) pom(ctx context.Context, group, artifact, version string) *pomXML {
	for _, s := range []string{group, artifact, version} {
		if !coordinateRe.MatchString(s) || strings.Contains(s, "..") {
			return nil
		}
	}
	address := r.url + "/" + path.Join(strings.ReplaceAll(group, ".", "/"), artifact, version, artifact+"-"+version+".pom")
	published.Lock()
	known, ok := published.m[address]
	published.Unlock()
	if ok && (known.pom != nil || time.Now().Before(known.until)) {
		return known.pom
	}
	if r.down.Load() {
		return nil
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil
	}
	p, err := r.get(ctx, address)
	if err != nil {
		if ctx.Err() == nil && !r.down.Swap(true) {
			r.failed.Store(&err)
		}
		return nil
	}
	published.Lock()
	defer published.Unlock()
	if len(published.m) >= maxPublished {
		clear(published.m)
	}
	published.m[address] = publishedPOM{p, time.Now().Add(answerTTL)}
	return p
}

func (r *repository) get(ctx context.Context, address string) (*pomXML, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "chark")
	resp, err := r.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // without the URL, which may hold a password
			err = ue.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil
	case resp.StatusCode != http.StatusOK:
		return nil, errors.New(resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestSize))
	if err != nil {
		return nil, err
	}
	p, err := parsePOM(b)
	if err != nil {
		return nil, nil //nolint:nilerr // a damaged one is like a missing one: its artifact stays without dependencies
	}
	return p, nil
}

// warning returns the failure of the repository, once.
func (r *repository) warning() error {
	if err := r.failed.Swap(nil); err != nil {
		return fmt.Errorf("the Maven repository does not answer, the dependencies of the dependencies are not listed: %w", *err)
	}
	return nil
}

// node is a dependency in the graph of a project.
type node struct {
	component *model.Component
	dep       pomDep
	excluded  []pomDep // what the ones before it do not want
}

func isExcluded(list []pomDep, group, artifact string) bool {
	for _, x := range list {
		if (x.GroupID == "*" || x.GroupID == group) && (x.ArtifactID == "*" || x.ArtifactID == artifact) {
			return true
		}
	}
	return false
}

// transitive adds what the dependencies depend on, as Maven chooses it: of two versions the
// nearest to the project, unless its dependencyManagement says another.
func (c *cataloger) transitive(ctx context.Context, e *effective, roots []node, location string, part *model.Partial) {
	at := map[string]*model.Component{}
	for _, n := range roots {
		at[n.dep.GroupID+":"+n.dep.ArtifactID] = n.component
	}
	// First what is used, then what is only for the tests.
	for _, tests := range []bool{false, true} {
		var queue []node
		for _, n := range roots {
			if (n.component.Scope == model.ScopeExcluded) == tests {
				queue = append(queue, n)
			}
		}
		for len(queue) > 0 && len(at) < maxTransitive && ctx.Err() == nil {
			n := queue[0]
			queue = queue[1:]
			if n.component.Version == "" {
				continue
			}
			p := c.download(ctx, n.component.Group, n.component.Name, n.component.Version)
			if p == nil {
				continue
			}
			x := c.effective(ctx, p, nil)
			excluded := append(n.excluded[:len(n.excluded):len(n.excluded)], n.dep.Exclusions...)
			for _, d := range x.dependencies {
				managed := x.managed[d.GroupID+":"+d.ArtifactID]
				scope := firstNonEmpty(d.Scope, managed.Scope)
				if scope == "test" || scope == "provided" || scope == "system" || firstNonEmpty(d.Optional, managed.Optional) == "true" ||
					strings.Contains(d.GroupID+d.ArtifactID, "${") || isExcluded(excluded, d.GroupID, d.ArtifactID) {
					continue
				}
				key := d.GroupID + ":" + d.ArtifactID
				if old := at[key]; old != nil {
					part.Relate(n.component.ID, old.ID, model.RelDependsOn)
					continue
				}
				version, ok := x.resolve(firstNonEmpty(d.Version, managed.Version))
				if v := e.managed[key].Version; v != "" {
					version, ok = e.resolve(v)
				}
				comp := &model.Component{
					Type: model.TypeLibrary, Ecosystem: "maven", Group: d.GroupID, Name: d.ArtifactID, Scope: n.component.Scope,
					Locations: []string{location}, FoundBy: Name,
					Identified: model.Identification{Method: model.IDManifest, Confidence: 0.6, Evidence: "pom.xml of " + n.component.Name + " in the Maven repository"},
					Properties: map[string]string{"maven:transitive": "true"},
				}
				if ok && version != "" && !isVersionRange(version) {
					comp.Version = version
				} else {
					comp.Properties["chark:unresolved"] = firstNonEmpty(version, "inherited")
				}
				comp.PURL = purl(comp.Group, comp.Name, comp.Version)
				part.AddComponent(comp)
				part.Relate(n.component.ID, comp.ID, model.RelDependsOn)
				at[key] = comp
				d.Exclusions = append(d.Exclusions, managed.Exclusions...)
				queue = append(queue, node{comp, d, excluded})
			}
		}
	}
}
