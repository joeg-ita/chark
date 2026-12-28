package image

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/joeg-ita/chark/internal/egress"
)

// Errors that explain why an image was not downloaded.
var (
	ErrDisabled   = errors.New("this server does not scan images of registries")
	ErrRef        = errors.New("invalid image reference")
	ErrHost       = errors.New("this server does not allow images of this registry")
	ErrTooLarge   = errors.New("the image is over the size limit")
	ErrNotFound   = errors.New("image not found, or its credentials are missing or wrong")
	ErrConnection = errors.New("cannot connect to the registry")
	ErrRate       = errors.New("the registry refuses more requests for now: try again later, or set a credential")
)

// DockerHub is the registry of the references without one.
const DockerHub = "docker.io"

// Ref is a reference to an image.
type Ref struct{ Host, Repository, Tag, Digest string }

var (
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// ParseRef reads a reference as Docker does: the registry is Docker Hub and the tag is latest,
// if they are missing.
func ParseRef(s string) (r Ref, err error) {
	bad := fmt.Errorf("%w: expected [registry/]repository[:tag][@sha256:digest]", ErrRef)
	if len(s) > 1000 {
		return r, bad
	}
	name, digest, hasDigest := strings.Cut(s, "@")
	if hasDigest && !digestPattern.MatchString(digest) {
		return r, bad
	}
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, r.Tag = name[:i], name[i+1:]
		if !tagPattern.MatchString(r.Tag) {
			return r, bad
		}
	} else if !hasDigest {
		r.Tag = "latest"
	}
	r.Host, r.Repository, r.Digest = DockerHub, name, digest
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		host, ok := egress.Host(first)
		if !ok {
			return r, bad
		}
		r.Host, r.Repository = host, rest
	}
	if r.Host == "index.docker.io" || r.Host == "registry-1.docker.io" {
		r.Host = DockerHub
	}
	if r.Host == DockerHub && !strings.Contains(r.Repository, "/") {
		r.Repository = "library/" + r.Repository
	}
	if len(r.Repository) > 255 || !repositoryPattern.MatchString(r.Repository) {
		return r, bad
	}
	return r, nil
}

func (r Ref) String() string {
	s := r.Host + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Name is the last part of the repository, with the tag.
func (r Ref) Name() string {
	n := r.Repository[strings.LastIndexByte(r.Repository, '/')+1:]
	if r.Tag != "" {
		n += ":" + r.Tag
	}
	return n
}

// Config of a Fetcher.
type Config struct {
	Enabled bool
	// AllowedHosts, if not empty, are the only registries that can be asked. They can send to
	// any public address for the credentials and the layers.
	AllowedHosts []string
	// PrivateHosts can have an address that is not public.
	PrivateHosts []string
	MaxSize      int64 // of the compressed layers
	// RootCAs replaces the certificate authorities of the system.
	RootCAs *x509.CertPool
}

// Fetcher downloads images.
type Fetcher struct{ cfg Config }

// NewFetcher creates a Fetcher.
func NewFetcher(cfg Config) *Fetcher { return &Fetcher{cfg} }

// Credential of a registry.
type Credential struct{ Username, Token string }

// Check validates what a user asked for, without connecting.
func (f *Fetcher) Check(ref, platform string) (Ref, error) {
	if !f.cfg.Enabled {
		return Ref{}, ErrDisabled
	}
	r, err := ParseRef(ref)
	if err != nil {
		return r, err
	}
	host, _, _ := strings.Cut(r.Host, ":")
	if !(egress.Dialer{AllowedHosts: f.cfg.AllowedHosts}).Allowed(host) {
		return r, ErrHost
	}
	return r, CheckPlatform(platform)
}

// session is the download of an image.
type session struct {
	http  *http.Client
	ref   Ref
	cred  *Credential
	left  atomic.Int64 // bytes that can still be received
	mu    sync.Mutex
	token string // the header Authorization
}

// Fetch downloads an image in dir, which must not exist.
func (f *Fetcher) Fetch(ctx context.Context, ref, platform string, cred *Credential, dir string) (*Image, error) {
	r, err := f.Check(ref, platform)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	out := egress.Dialer{PrivateHosts: f.cfg.PrivateHosts}
	tr := &http.Transport{
		// No Proxy: it would connect on our behalf, without the check on the address.
		DialContext:           out.DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: f.cfg.RootCAs},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: time.Minute,
	}
	defer tr.CloseIdleConnections()
	s := &session{ref: r, cred: cred, http: &http.Client{Transport: tr, CheckRedirect: func(q *http.Request, via []*http.Request) error {
		if q.URL.Scheme != "https" || len(via) >= 5 {
			return errors.New("refused redirect")
		}
		return nil
	}}}
	s.left.Store(f.cfg.MaxSize + 4*maxJSON)
	img, err := s.fetch(ctx, platform, dir, f.cfg.MaxSize)
	if err != nil {
		return nil, explain(ctx, err)
	}
	return img, nil
}

// explain hides the addresses in the errors of the network.
func explain(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, e := range []error{ErrTooLarge, ErrNotFound, ErrRate, egress.ErrNotPublic} {
		if errors.Is(err, e) {
			return e
		}
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrPlatform) || errors.Is(err, ErrMany) {
		return err
	}
	if errors.As(err, new(*os.PathError)) {
		return errors.New("the server cannot write its working files")
	}
	return ErrConnection
}

const (
	typeOCIIndex   = "application/vnd.oci.image.index.v1+json"
	typeOCI        = "application/vnd.oci.image.manifest.v1+json"
	typeDockerList = "application/vnd.docker.distribution.manifest.list.v2+json"
	typeDocker     = "application/vnd.docker.distribution.manifest.v2+json"
)

func (s *session) fetch(ctx context.Context, platform, dir string, maxSize int64) (*Image, error) {
	img := &Image{Ref: s.ref.String()}
	id := cmp.Or(s.ref.Digest, s.ref.Tag)
	for range 4 { // an index can have others
		b, err := s.small(ctx, "manifests/"+id)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		img.Digest = "sha256:" + hex.EncodeToString(sum[:])
		if strings.HasPrefix(id, "sha256:") && id != img.Digest {
			return nil, fmt.Errorf("%w: the content does not have the digest asked for", ErrInvalid)
		}
		m, err := parseManifest(b)
		if err != nil {
			return nil, err
		}
		if len(m.Manifests) > 0 {
			d, err := choose(m.Manifests, platform)
			if err != nil {
				return nil, err
			}
			id = d.Digest
			continue
		}
		total := int64(0)
		for _, l := range m.Layers {
			if total += l.Size; total > maxSize || total < 0 {
				return nil, ErrTooLarge
			}
		}
		config := filepath.Join(dir, "config.json")
		if err := s.blob(ctx, m.Config.Digest, config); err != nil {
			return nil, err
		}
		if b, err = os.ReadFile(config); err != nil {
			return nil, err
		}
		if err := img.configure(b); err != nil {
			return nil, err
		}
		if err := s.layers(ctx, m, dir); err != nil {
			return nil, err
		}
		return img, img.add(m, func(d string) (io.ReadCloser, error) { return os.Open(layerPath(dir, d)) })
	}
	return nil, fmt.Errorf("%w: too many indexes", ErrInvalid)
}

func layerPath(dir, digest string) string {
	return filepath.Join(dir, strings.TrimPrefix(digest, "sha256:"))
}

// layers downloads a few of them at once.
func (s *session) layers(ctx context.Context, m manifest, dir string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var todo []string
	for _, l := range m.Layers {
		if !foreign(l) && !slices.Contains(todo, l.Digest) {
			todo = append(todo, l.Digest)
		}
	}
	in := make(chan string)
	var wg sync.WaitGroup
	for range min(3, len(todo)) {
		wg.Go(func() {
			for d := range in {
				if err := s.blob(ctx, d, layerPath(dir, d)); err != nil {
					cancel(err)
				}
			}
		})
	}
	for _, d := range todo {
		in <- d // after an error the others fail at once
	}
	close(in)
	wg.Wait()
	return context.Cause(ctx)
}

// blob writes a blob to a file, if it has the right digest.
func (s *session) blob(ctx context.Context, digest, name string) error {
	res, err := s.get(ctx, "blobs/"+digest)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), &counted{s, res.Body})
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return verify(h, digest)
}

func verify(h hash.Hash, digest string) error {
	if "sha256:"+hex.EncodeToString(h.Sum(nil)) != digest {
		return fmt.Errorf("%w: a layer does not have its digest", ErrInvalid)
	}
	return nil
}

type counted struct {
	s *session
	r io.Reader
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.s.left.Add(-int64(n)) < 0 {
		return 0, ErrTooLarge
	}
	return n, err
}

func (s *session) small(ctx context.Context, what string) ([]byte, error) {
	res, err := s.get(ctx, what)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return readSmall(res.Body)
}

func readSmall(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxJSON+1))
	if err == nil && len(b) > maxJSON {
		err = fmt.Errorf("%w: a document is too large", ErrInvalid)
	}
	return b, err
}

// get asks the registry, that may want a token first.
func (s *session) get(ctx context.Context, what string) (*http.Response, error) {
	host := s.ref.Host
	if host == DockerHub {
		host = "registry-1.docker.io"
	}
	for attempt := 1; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/v2/"+s.ref.Repository+"/"+what, nil)
		if err != nil {
			return nil, err
		}
		for _, t := range []string{typeOCIIndex, typeOCI, typeDockerList, typeDocker} {
			req.Header.Add("Accept", t)
		}
		req.Header.Set("User-Agent", "chark")
		s.mu.Lock()
		used := s.token
		s.mu.Unlock()
		if used != "" {
			req.Header.Set("Authorization", used) // not sent to other hosts after a redirect
		}
		res, err := s.http.Do(req)
		if err != nil {
			return nil, err
		}
		if res.StatusCode == http.StatusOK {
			return res, nil
		}
		challenge := res.Header.Get("WWW-Authenticate")
		res.Body.Close()
		switch {
		case res.StatusCode == http.StatusUnauthorized && attempt == 1:
			if err := s.login(ctx, challenge, used); err != nil {
				return nil, err
			}
		case res.StatusCode == http.StatusTooManyRequests:
			return nil, ErrRate
		case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden, res.StatusCode == http.StatusNotFound:
			return nil, ErrNotFound
		default:
			return nil, fmt.Errorf("the registry answered %s", res.Status)
		}
	}
}

var challengeParam = regexp.MustCompile(`([a-z_]+)="([^"]*)"`)

// login gets a token as the answer of the registry says, unless another download has already
// replaced the one used.
func (s *session) login(ctx context.Context, challenge, used string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != used {
		return nil
	}
	scheme, params, _ := strings.Cut(challenge, " ")
	switch strings.ToLower(scheme) {
	case "basic":
		if s.cred == nil {
			return ErrNotFound
		}
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(s.cred.Username, s.cred.Token)
		s.token = r.Header.Get("Authorization")
		return nil
	case "bearer":
	default:
		return ErrNotFound
	}
	p := map[string]string{}
	for _, m := range challengeParam.FindAllStringSubmatch(params, -1) {
		p[m[1]] = m[2]
	}
	u, err := url.Parse(p["realm"])
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ErrNotFound
	}
	q := u.Query()
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	q.Set("scope", "repository:"+s.ref.Repository+":pull") // never more than this
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "chark")
	if s.cred != nil {
		req.SetBasicAuth(s.cred.Username, s.cred.Token)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ErrNotFound
	}
	b, err := readSmall(res.Body)
	if err != nil {
		return err
	}
	var t struct {
		Token  string `json:"token"`
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal(b, &t); err != nil || cmp.Or(t.Token, t.Access) == "" {
		return ErrNotFound
	}
	s.token = "Bearer " + cmp.Or(t.Token, t.Access)
	return nil
}
