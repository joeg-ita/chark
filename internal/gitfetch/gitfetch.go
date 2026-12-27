// Package gitfetch downloads one commit of a remote git repository. The URL comes from the
// users of the server, so the connections are limited: https only, and only to public
// addresses unless the configuration says otherwise.
package gitfetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/sideband"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"

	"github.com/joeg-ita/chark/internal/unpack"
)

// Errors that explain why a repository was not fetched.
var (
	ErrDisabled   = errors.New("this server does not scan git repositories")
	ErrURL        = errors.New("invalid repository URL")
	ErrRef        = errors.New("invalid ref")
	ErrHost       = errors.New("this server does not allow repositories of this host")
	ErrNotPublic  = errors.New("the host does not have a public address")
	ErrTooLarge   = errors.New("the repository is over the size limit")
	ErrNotFound   = errors.New("repository not found, or its credentials are missing or wrong")
	ErrNoRef      = errors.New("the ref does not exist")
	ErrCommit     = errors.New("the git server does not allow downloading this commit directly: use a branch or a tag")
	ErrConnection = errors.New("cannot connect to the git server")
)

// Config of a Fetcher.
type Config struct {
	Enabled bool
	// AllowedHosts, if not empty, are the only hosts reachable.
	AllowedHosts []string
	// PrivateHosts can have an address that is not public.
	PrivateHosts []string
	// MaxSize limits the bytes downloaded and, separately, those of the files.
	MaxSize int64
	// RootCAs replaces the certificate authorities of the system.
	RootCAs *x509.CertPool
}

// Fetcher downloads repositories.
type Fetcher struct{ cfg Config }

// New creates a Fetcher.
func New(cfg Config) *Fetcher { return &Fetcher{cfg} }

// Credential of a repository.
type Credential struct{ Username, Token string }

// Result of a fetch.
type Result struct {
	Commit string
	// Warnings lists what the repository contains but was not downloaded.
	Warnings []string
}

var (
	refPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./@+#=-]{0,254}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hostPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,252}[a-z0-9])?(:[1-9][0-9]{0,4})?$`)
)

// Host returns the canonical form of a host with an optional port, as used to look up the
// credentials: lower case, without the default port.
func Host(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(host), ":443")
	if !hostPattern.MatchString(h) || strings.Contains(h, "..") {
		return "", fmt.Errorf("%w: host %q", ErrURL, host)
	}
	return h, nil
}

// Check validates what a user asked for, without connecting, and returns the host.
func (f *Fetcher) Check(rawURL, ref string) (host string, err error) {
	if !f.cfg.Enabled {
		return "", ErrDisabled
	}
	u, err := url.Parse(rawURL)
	switch {
	case err != nil || len(rawURL) > 2000: // the error would quote the URL, with its password
		return "", ErrURL
	case u.Scheme != "https":
		return "", fmt.Errorf("%w: it must start with https://", ErrURL)
	case u.User != nil:
		return "", fmt.Errorf("%w: credentials are not accepted here, set them in the project", ErrURL)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Trim(u.Path, "/") == "":
		return "", fmt.Errorf("%w: expected https://host/path", ErrURL)
	}
	if host, err = Host(u.Host); err != nil {
		return "", err
	}
	if !f.allowed(u.Hostname()) {
		return "", ErrHost
	}
	if ref != "" && (!refPattern.MatchString(ref) || strings.Contains(ref, "..")) {
		return "", ErrRef
	}
	return host, nil
}

// Name returns the name of the repository, for the reports.
func Name(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(path.Base(strings.TrimRight(u.Path, "/")), ".git")
}

// Key is the same for the usual ways of writing the URL of one repository.
func Key(rawURL string) string {
	host, p, _ := strings.Cut(strings.TrimPrefix(rawURL, "https://"), "/")
	host = strings.TrimSuffix(strings.ToLower(host), ":443")
	return host + "/" + strings.TrimSuffix(strings.Trim(p, "/"), ".git")
}

func hostname(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

func (f *Fetcher) allowed(host string) bool {
	return len(f.cfg.AllowedHosts) == 0 || slices.Contains(f.cfg.AllowedHosts, hostname(host))
}

// notPublic are the ranges, besides those known to netip, that must not be reached.
var notPublic = func() (out []netip.Prefix) {
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		// In IPv6 only 2000::/3 is public; these parts of it embed an IPv4 address or are reserved.
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var global6 = netip.MustParsePrefix("2000::/3")

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is6() && !global6.Contains(a) {
		return false
	}
	return !slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) })
}

// dial is the only way out. The check is made on the address being connected to, after the
// name was resolved: redirects and DNS answers that change do not get around it.
func (f *Fetcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !f.allowed(host) {
		return nil, ErrHost
	}
	d := net.Dialer{Timeout: 30 * time.Second}
	if !slices.Contains(f.cfg.PrivateHosts, hostname(host)) {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !public(ap.Addr()) {
				return ErrNotPublic
			}
			return nil
		}
	}
	return d.DialContext(ctx, network, addr)
}

// guard refuses plain http and counts the bytes received.
type guard struct {
	next http.RoundTripper
	left atomic.Int64
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, fmt.Errorf("%w: redirected to a URL that is not https", ErrURL)
	}
	res, err := g.next.RoundTrip(r)
	if err == nil {
		res.Body = &countedBody{res.Body, g}
	}
	return res, err
}

type countedBody struct {
	io.ReadCloser
	g *guard
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.g.left.Add(-int64(n)) < 0 {
		return 0, ErrTooLarge
	}
	return n, err
}

// Fetch downloads the commit ref points to ("" = the default branch) and writes its files in
// dst, which must not exist. gitDir, which must not exist either, is used during the download
// and removed.
func (f *Fetcher) Fetch(ctx context.Context, rawURL, ref string, cred *Credential, gitDir, dst string) (Result, error) {
	if _, err := f.Check(rawURL, ref); err != nil {
		return Result{}, err
	}
	tr := &http.Transport{
		// No Proxy: it would connect on our behalf, without the check on the address.
		DialContext:           f.dial,
		TLSClientConfig:       &tls.Config{RootCAs: f.cfg.RootCAs},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
	}
	defer tr.CloseIdleConnections()
	g := &guard{next: tr}
	g.left.Store(f.cfg.MaxSize)
	defer os.RemoveAll(gitDir)
	res, err := f.fetch(ctx, &http.Client{Transport: g}, rawURL, ref, cred, gitDir, dst)
	if err == nil {
		return res, nil
	}
	return Result{}, explain(ctx, err, g.left.Load() < 0)
}

// explain turns the errors of the libraries into ours. The answers of the resolver and the
// addresses of the internal network stay out of the messages, which the users read.
func explain(ctx context.Context, err error, tooLarge bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if tooLarge || errors.Is(err, unpack.ErrTooLarge) {
		return ErrTooLarge
	}
	for _, e := range []error{ErrHost, ErrNotPublic, ErrURL, ErrNoRef, ErrCommit} {
		if errors.Is(err, e) {
			return e // without what wraps it, which may quote an address
		}
	}
	for _, e := range []error{transport.ErrAuthenticationRequired, transport.ErrAuthorizationFailed, transport.ErrRepositoryNotFound} {
		if errors.Is(err, e) {
			return ErrNotFound
		}
	}
	var op *net.OpError
	var dns *net.DNSError
	if errors.As(err, &op) || errors.As(err, &dns) {
		return ErrConnection
	}
	return fmt.Errorf("fetching the repository: %w", err)
}

func (f *Fetcher) fetch(ctx context.Context, hc *http.Client, rawURL, ref string, cred *Credential, gitDir, dst string) (Result, error) {
	ep, err := transport.NewEndpoint(rawURL)
	if err != nil {
		return Result{}, ErrURL
	}
	var auth transport.AuthMethod
	if cred != nil {
		auth = &githttp.BasicAuth{Username: cred.Username, Password: cred.Token}
	}
	s, err := githttp.NewClient(hc).NewUploadPackSession(ep, auth)
	if err != nil {
		return Result{}, err
	}
	defer s.Close()
	adv, err := s.AdvertisedReferencesContext(ctx)
	if err != nil {
		return Result{}, err
	}
	want, err := resolve(adv, ref)
	if err != nil {
		return Result{}, err
	}
	req := packp.NewUploadPackRequestFromCapabilities(adv.Capabilities)
	req.Wants = []plumbing.Hash{want}
	if adv.Capabilities.Supports(capability.Shallow) {
		if err := req.Capabilities.Set(capability.Shallow); err != nil {
			return Result{}, err
		}
		req.Depth = packp.DepthCommits(1)
	}
	resp, err := s.UploadPack(ctx, req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Close()
	var pack io.Reader = resp
	switch {
	case req.Capabilities.Supports(capability.Sideband64k):
		pack = sideband.NewDemuxer(sideband.Sideband64k, resp)
	case req.Capabilities.Supports(capability.Sideband):
		pack = sideband.NewDemuxer(sideband.Sideband, resp)
	}
	if err := os.Mkdir(gitDir, 0o700); err != nil {
		return Result{}, err
	}
	// Large objects are read from the disk, not kept in memory.
	st := filesystem.NewStorageWithOptions(osfs.New(filepath.Clean(gitDir)), cache.NewObjectLRU(32*cache.MiByte),
		filesystem.Options{ExclusiveAccess: true, LargeObjectThreshold: 8 << 20})
	if err := packfile.UpdateObjectStorage(st, pack); err != nil {
		return Result{}, err
	}
	commit, err := peel(st, want)
	if err != nil {
		return Result{}, err
	}
	out, err := unpack.Open(dst, f.cfg.MaxSize, unpack.MaxFiles)
	if err != nil {
		return Result{}, err
	}
	defer out.Close()
	c := checkout{ctx: ctx, st: st, out: out}
	if err := c.tree(commit.TreeHash, ""); err != nil {
		return Result{}, err
	}
	return Result{Commit: commit.Hash.String(), Warnings: c.warnings()}, nil
}

// resolve finds the object to ask for.
func resolve(adv *packp.AdvRefs, ref string) (plumbing.Hash, error) {
	if ref == "" {
		if adv.Head == nil {
			return plumbing.ZeroHash, fmt.Errorf("%w: the repository has no default branch", ErrNoRef)
		}
		return *adv.Head, nil
	}
	for _, name := range []string{ref, "refs/heads/" + ref, "refs/tags/" + ref} {
		if h, ok := adv.References[name]; ok {
			return h, nil
		}
	}
	if !commitPattern.MatchString(ref) {
		return plumbing.ZeroHash, ErrNoRef
	}
	h := plumbing.NewHash(ref)
	if adv.Capabilities.Supports(capability.AllowReachableSHA1InWant) || adv.Capabilities.Supports("allow-any-sha1-in-want") {
		return h, nil
	}
	for _, tip := range adv.References {
		if tip == h {
			return h, nil
		}
	}
	return plumbing.ZeroHash, ErrCommit
}

// peel follows the annotated tags to a commit.
func peel(st *filesystem.Storage, h plumbing.Hash) (*object.Commit, error) {
	for range 10 {
		tag, err := object.GetTag(st, h)
		if err != nil {
			break
		}
		h = tag.Target
	}
	c, err := object.GetCommit(st, h)
	if err != nil {
		return nil, fmt.Errorf("%w: it is not a commit", ErrNoRef)
	}
	return c, nil
}

type checkout struct {
	ctx                       context.Context
	st                        *filesystem.Storage
	out                       *unpack.Dir
	links, submodules, lfsPtr int
}

func (c *checkout) tree(h plumbing.Hash, prefix string) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	t, err := object.GetTree(c.st, h)
	if err != nil {
		return err
	}
	for _, e := range t.Entries {
		if strings.Contains(e.Name, "/") {
			return fmt.Errorf("%w: %q", unpack.ErrPath, e.Name)
		}
		name := prefix + e.Name
		switch e.Mode {
		case filemode.Dir:
			if err := c.out.Mkdir(name); err != nil {
				return err
			}
			if err := c.tree(e.Hash, name+"/"); err != nil {
				return err
			}
		case filemode.Submodule:
			c.submodules++
		case filemode.Symlink:
			c.links++
		default:
			if err := c.file(name, e); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return nil
}

func (c *checkout) file(name string, e object.TreeEntry) error {
	b, err := object.GetBlob(c.st, e.Hash)
	if err != nil {
		return err
	}
	r, err := b.Reader()
	if err != nil {
		return err
	}
	defer r.Close()
	var content io.Reader = r
	if b.Size < 1024 { // the largest pointer file
		small, err := io.ReadAll(io.LimitReader(r, b.Size))
		if err != nil {
			return err
		}
		if strings.HasPrefix(string(small), "version https://git-lfs.github.com/spec/") {
			c.lfsPtr++
		}
		content = strings.NewReader(string(small))
	}
	return c.out.File(name, e.Mode == filemode.Executable, b.Size, content)
}

func (c *checkout) warnings() (out []string) {
	for _, w := range []struct {
		n    int
		what string
	}{
		{c.submodules, "submodules are not downloaded"},
		{c.lfsPtr, "files stored with Git LFS are not downloaded"},
		{c.links, "symbolic links are ignored"},
	} {
		if w.n > 0 {
			out = append(out, fmt.Sprintf("%s: %d", w.what, w.n))
		}
	}
	return out
}
