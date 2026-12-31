package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/simulate"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// progressTimeout is how long a large upload or download can stay without progress.
const progressTimeout = time.Minute

// raw is an answer that is not JSON of the API.
type raw struct {
	contentType, filename string
	body                  []byte
}

func toGitCredential(c store.GitCredential) api.GitCredential {
	return api.GitCredential{Host: c.Host, Username: c.Username, CreatedBy: c.CreatedByName, UpdatedAt: c.UpdatedAt}
}

func (s *Server) listGitCredentials(q *request) (any, error) {
	cs, err := s.Store.ListGitCredentials(q.Context(), q.project.ID)
	return api.GitCredentialList{Items: convert(cs, toGitCredential)}, err
}

func (s *Server) setGitCredential(q *request) (any, error) {
	var in api.SetGitCredentialRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	host, err := gitfetch.Host(q.PathValue("host"))
	if err != nil {
		return nil, err
	}
	if in.Username == "" {
		in.Username = "git"
	}
	if in.Token == "" || len(in.Token) > 4096 || strings.ContainsFunc(in.Username+in.Token, unicode.IsControl) || strings.Contains(in.Username, ":") {
		return nil, invalid("the token is empty or too long, or username and token contain characters that are not allowed")
	}
	if s.Jobs.Secrets == nil {
		return nil, fail(http.StatusConflict, api.CodeNotConfigured, "this server has no key to encrypt the credentials (secrets_key_file)")
	}
	c := store.GitCredential{ProjectID: q.project.ID, Host: host, Username: in.Username, CreatedBy: q.principal.ID, CreatedByName: q.principal.Name,
		Token: s.Jobs.Secrets.Seal(in.Token, jobs.CredentialContext(q.project.ID, host)), UpdatedAt: s.now()}
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		ev := s.event(q, "git-credential.set", "git-credential", host)
		ev.Details = map[string]string{"username": in.Username}
		return ev, tx.SetGitCredential(ctx, c)
	})
	return toGitCredential(c), err
}

func (s *Server) removeGitCredential(q *request) (any, error) {
	host, err := gitfetch.Host(q.PathValue("host"))
	if err != nil {
		return nil, err
	}
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "git-credential.remove", "git-credential", host), tx.DeleteGitCredential(ctx, q.project.ID, host)
	})
}

func toScan(sc store.Scan) (api.Scan, error) {
	out := api.Scan{ID: sc.ID, Target: sc.Target, Name: sc.Name, Kind: sc.Kind, SHA256: sc.SHA256, Size: sc.Size,
		CreatedBy: api.Actor{Kind: string(sc.CreatedByKind), ID: sc.CreatedByID, Name: sc.CreatedByName}, CreatedAt: sc.CreatedAt,
		Status: string(sc.Status), StartedAt: sc.StartedAt, FinishedAt: sc.FinishedAt, Error: sc.Error,
		CheckedAt: sc.CheckedAt, RecheckOf: sc.RecheckOf}
	if sc.Kind == store.KindGit {
		out.Git = &api.ScannedRepo{URL: sc.GitURL, Ref: sc.GitRef, Commit: sc.GitCommit}
	}
	if sc.Kind == store.KindImage {
		out.Image = &api.ScannedImage{Ref: sc.ImageRef, Digest: sc.ImageDigest}
	}
	if sc.Vulnerabilities != nil {
		if err := json.Unmarshal(sc.Vulnerabilities, &out.Vulnerabilities); err != nil {
			return out, err
		}
	}
	return out, json.Unmarshal(sc.Options, &out.Options)
}

func (s *Server) listScans(q *request) (any, error) {
	p, before, err := q.pageBefore()
	if err != nil {
		return nil, err
	}
	targetID := ""
	if slug := q.URL.Query().Get("target"); slug != "" {
		t, err := s.Store.Target(q.Context(), q.project.ID, slug)
		if err != nil {
			return nil, noTarget(err)
		}
		targetID = t.ID
	}
	scs, err := s.Store.ListScans(q.Context(), q.project.ID, targetID, before, p.Limit)
	if err != nil {
		return nil, err
	}
	out := api.ScanList{Items: []api.Scan{}, NextCursor: next(p, len(scs), func() string { return strconv.FormatInt(scs[len(scs)-1].Seq, 10) })}
	for _, sc := range scs {
		v, err := toScan(sc)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func (s *Server) getScan(q *request) (any, error) {
	sc, err := s.Store.Scan(q.Context(), q.project.ID, q.PathValue("scan"))
	if err != nil {
		return nil, err
	}
	return toScan(sc)
}

// createScan accepts a git repository or an image of a registry as JSON, or an upload as multipart/form-data.
func (s *Server) createScan(q *request) (any, error) {
	// Before receiving gigabytes that would be refused. The exact check is in CreateScan.
	err := s.Store.CheckQuota(q.Context(), q.project.ID, max(q.ContentLength, 0), s.Jobs.Quota())
	if err != nil {
		return nil, err
	}
	sc := store.Scan{ProjectID: q.project.ID, CreatedByKind: q.principal.Kind, CreatedByID: q.principal.ID, CreatedByName: q.principal.Name}
	var opts *api.ScanOptions
	target := ""
	if mt, _, _ := mime.ParseMediaType(q.Header.Get("Content-Type")); mt == "multipart/form-data" {
		opts, target, err = s.receive(q, &sc)
	} else {
		var in api.GitScanRequest
		if err = q.decode(&in); err == nil && in.Image != nil {
			opts, target, err = s.fromRegistry(in, &sc)
		} else if err == nil {
			err = s.registered(q.Context(), q.project.ID, &in)
		}
		if err == nil && in.Image == nil {
			_, err = s.Jobs.Git.Check(in.Git.URL, in.Git.Ref)
		}
		if err == nil && in.Image == nil {
			opts, target = in.Options, in.Target
			sc.Kind, sc.GitURL, sc.GitRef, sc.Name = store.KindGit, in.Git.URL, in.Git.Ref, gitfetch.Name(in.Git.URL)
			err = checkNames(sc.Name, target)
		}
	}
	if err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &api.ScanOptions{}
	}
	err = s.checkOptions(*opts)
	if err == nil {
		sc.Options, err = json.Marshal(opts)
	}
	if err == nil {
		sc.CreatedAt = s.now()
		err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
			if err := s.assign(ctx, tx, q, &sc, target); err != nil {
				return store.AuditEvent{}, err
			}
			created, err := tx.CreateScan(ctx, sc, s.Jobs.Quota())
			if err != nil {
				return store.AuditEvent{}, err
			}
			sc = created
			ev := s.event(q, "scan.create", "scan", sc.ID)
			ev.Details = map[string]string{"kind": sc.Kind, "target": sc.Target, "name": sc.Name}
			if sc.GitURL != "" {
				ev.Details["url"], ev.Details["ref"] = sc.GitURL, sc.GitRef
			}
			if sc.ImageRef != "" {
				ev.Details["image"] = sc.ImageRef
			}
			return ev, nil
		})
	}
	if err != nil {
		s.Jobs.Discard(sc.Upload)
		return nil, err
	}
	s.Jobs.Wake()
	q.w.Header().Set("Location", api.Prefix+"/projects/"+q.project.Slug+"/scans/"+sc.ID)
	return toScan(sc)
}

// fromRegistry fills a scan of an image to download.
func (s *Server) fromRegistry(in api.GitScanRequest, sc *store.Scan) (*api.ScanOptions, string, error) {
	if in.Git != nil {
		return nil, "", invalid("git and image cannot be together")
	}
	platform := ""
	if in.Options != nil {
		platform = in.Options.Platform
	}
	ref, err := s.Jobs.Images.Check(in.Image.Ref, platform)
	if err != nil {
		return nil, "", err
	}
	sc.Kind, sc.ImageRef, sc.Name = store.KindImage, ref.String(), ref.Name()
	return in.Options, in.Target, checkNames(sc.Name, in.Target)
}

// receive reads the two parts of an upload. If it succeeds sc.Upload is on the disk.
func (s *Server) receive(q *request, sc *store.Scan) (opts *api.ScanOptions, target string, err error) {
	// The limits of the other requests do not apply: what counts is that data keeps coming.
	q.Body = &progress{ReadCloser: http.MaxBytesReader(q.w, q.original, s.Jobs.MaxUpload+2*maxBody), rc: http.NewResponseController(q.w)}
	mr, err := q.MultipartReader()
	if err != nil {
		return nil, "", invalid("invalid multipart body")
	}
	part, err := mr.NextPart()
	if err != nil || part.FormName() != "request" {
		return nil, "", invalid(`the first part must be "request"`)
	}
	var in api.UploadScanRequest
	if err := decodeJSON(io.LimitReader(part, maxBody), &in); err != nil {
		return nil, "", err
	}
	if in.Kind != store.KindFile && in.Kind != store.KindDirectory {
		return nil, "", invalid("kind must be file or directory")
	}
	if err := checkNames(in.Name, in.Target); err != nil {
		return nil, "", err
	}
	if in.Options != nil {
		if err := s.checkOptions(*in.Options); err != nil {
			return nil, "", err
		}
	}
	if part, err = mr.NextPart(); err != nil || part.FormName() != "artifact" {
		return nil, "", invalid(`the second part must be "artifact"`)
	}
	up, err := s.Jobs.Receive(part)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			err = jobs.ErrUploadTooLarge
		}
		return nil, "", err
	}
	if _, err := mr.NextPart(); err != io.EOF {
		s.Jobs.Discard(up.Name)
		return nil, "", invalid("the body must end after the artifact")
	}
	sc.Name, sc.Kind, sc.Upload, sc.SHA256, sc.Size = in.Name, in.Kind, up.Name, up.SHA256, up.Size
	return in.Options, in.Target, nil
}

// checkNames checks the name of a file, which becomes one in the working directory, and the
// slug of a target, if any.
func checkNames(name, target string) error {
	if name == "" || name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, unicode.IsControl) {
		return invalid("name must be that of a file or directory, without a path")
	}
	if target != "" {
		return checkSlug(target)
	}
	return nil
}

func (s *Server) checkOptions(o api.ScanOptions) error {
	if err := s.checkSettings(api.ProjectSettings{Exclude: o.Exclude, MaxDepth: o.MaxDepth}); err != nil {
		return err
	}
	if m := int64(s.Jobs.Engine.Scan.MaxFileSize); o.MaxFileSize < 0 || o.MaxFileSize > m {
		return invalid("maxFileSize must be between 1 and %d", m)
	}
	if m := int64(s.Jobs.Timeout.Seconds()); o.TimeoutSeconds < 0 || o.TimeoutSeconds > m {
		return invalid("timeoutSeconds must be between 1 and %d", m)
	}
	if err := image.CheckPlatform(o.Platform); err != nil {
		return err
	}
	if o.AsOf != nil && o.AsOf.After(s.now()) {
		return invalid("asOf must not be in the future")
	}
	return nil
}

func (s *Server) cancelScan(q *request) (any, error) {
	id := q.PathValue("scan")
	sc, err := s.Store.Scan(q.Context(), q.project.ID, id)
	if err != nil {
		return nil, err
	}
	own := sc.CreatedByKind == q.principal.Kind && sc.CreatedByID == q.principal.ID
	if !own && !authz.Can(q.principal, authz.ScansManage, q.project.Authz()) {
		return nil, fail(http.StatusForbidden, api.CodeForbidden, "you can only cancel your own scans")
	}
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		sc, err = tx.CancelScan(ctx, q.project.ID, id, s.now())
		return s.event(q, "scan.cancel", "scan", id), err
	})
	if err != nil {
		return nil, err
	}
	if sc.Status.Finished() { // no worker had it
		s.Jobs.Discard(sc.Upload)
	}
	return toScan(sc)
}

func (s *Server) deleteScan(q *request) (any, error) {
	id := q.PathValue("scan")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "scan.delete", "scan", id), tx.DeleteScan(ctx, q.project.ID, id)
	})
}

// result reads what a scan of the project found, and what the project declares about it.
func (s *Server) result(q *request, id string) ([]byte, pqc.Context, error) {
	var none pqc.Context
	sc, err := s.Store.Scan(q.Context(), q.project.ID, id)
	if err != nil {
		return nil, none, err
	}
	if !sc.Status.Finished() {
		return nil, none, store.ErrActive
	}
	if sc.Status != store.Succeeded {
		return nil, none, fail(http.StatusConflict, api.CodeNoResult, "the scan did not succeed: it has no reports")
	}
	declared, err := s.Jobs.Declared(q.Context(), q.project.ID, sc.Target)
	if err != nil {
		return nil, none, err
	}
	b, err := s.Store.ScanResult(q.Context(), sc.ID)
	return b, declared, err
}

func (s *Server) diffScans(q *request) (any, error) {
	from, to := q.PathValue("base"), q.PathValue("scan")
	pr, err := toProject(q.project)
	if err != nil {
		return nil, err
	}
	a, of, err := s.result(q, from)
	if err != nil {
		return nil, err
	}
	b, and, err := s.result(q, to)
	if err != nil {
		return nil, err
	}
	d, err := s.Jobs.Diff(a, b, pr.Settings.DisabledPlugins, [2]pqc.Context{of, and})
	if err != nil {
		return nil, err
	}
	d.From, d.To = from, to
	return *d, nil
}

// maxUpgrades of a simulation.
const maxUpgrades = 500

func (s *Server) simulateScan(q *request) (any, error) {
	var in api.SimulationRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	switch {
	case len(in.Upgrades) == 0 && len(in.Suggest) == 0:
		return nil, invalid("upgrades or suggest is required")
	case len(in.Upgrades) > maxUpgrades:
		return nil, invalid("at most %d upgrades", maxUpgrades)
	case in.Severity != "" && !slices.Contains(model.Severities, in.Severity):
		return nil, invalid("severity must be one of: %s", strings.Join(model.Severities, ", "))
	}
	for _, x := range in.Suggest {
		if x != simulate.ForVulnerabilities && x != simulate.ForPQC {
			return nil, invalid("suggest must be vulnerabilities, pqc or both")
		}
	}
	id := q.PathValue("scan")
	result, declared, err := s.result(q, id)
	if err != nil {
		return nil, err
	}
	pr, err := toProject(q.project)
	if err != nil {
		return nil, err
	}
	out, err := s.Jobs.Simulate(q.Context(), q.project.ID, result, pr.Settings.DisabledPlugins, declared, in)
	if errors.Is(err, simulate.ErrRequest) {
		return nil, invalid("%v", err)
	}
	if err != nil {
		return nil, err
	}
	out.Scan = id
	return *out, nil
}

func (s *Server) getReport(q *request) (any, error) {
	id := q.PathValue("scan")
	result, declared, err := s.result(q, id)
	if err != nil {
		return nil, err
	}
	pr, err := toProject(q.project)
	if err != nil {
		return nil, err
	}
	format := q.PathValue("format")
	var profiles []string
	if p := q.URL.Query().Get("profile"); p != "" {
		profiles = strings.Split(p, ",")
	}
	b, err := s.Jobs.Report(q.Context(), result, pr.Settings.DisabledPlugins, declared, format, profiles...)
	if errors.Is(err, jobs.ErrProfile) {
		return nil, fail(http.StatusBadRequest, api.CodeInvalidRequest, err.Error())
	}
	if errors.Is(err, plugin.ErrNoContent) {
		return nil, fail(http.StatusConflict, api.CodeNoResult, err.Error())
	}
	if err != nil {
		return nil, err
	}
	out := raw{contentType: "text/plain; charset=utf-8", filename: id + "-" + format + ".txt", body: b}
	if format == "html" {
		out.contentType, out.filename = "text/html; charset=utf-8", id+".html"
	}
	for ext, ct := range map[string]string{"json": "application/json", "xml": "application/xml"} {
		if strings.HasSuffix(format, "-"+ext) {
			out.contentType, out.filename = ct, id+"-"+format+"."+ext
		}
	}
	return out, nil
}

// raw writes an answer that may be large, as long as the client keeps reading it.
func (s *Server) raw(w http.ResponseWriter, status int, r raw) {
	h := w.Header()
	h.Set("Content-Type", r.contentType)
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(r.filename)}))
	h.Set("Content-Length", strconv.Itoa(len(r.body)))
	w.WriteHeader(status)
	rc := http.NewResponseController(w)
	for b := r.body; len(b) > 0; {
		_ = rc.SetWriteDeadline(time.Now().Add(progressTimeout)) // not supported in the tests
		n := min(len(b), 1<<20)
		if _, err := w.Write(b[:n]); err != nil {
			return // the client is gone
		}
		b = b[n:]
	}
}

// progress moves the deadlines of the connection forward while a body is read.
type progress struct {
	io.ReadCloser
	rc *http.ResponseController
}

func (p *progress) Read(b []byte) (int, error) {
	_ = p.rc.SetReadDeadline(time.Now().Add(progressTimeout)) // not supported in the tests
	_ = p.rc.SetWriteDeadline(time.Now().Add(2 * progressTimeout))
	return p.ReadCloser.Read(b)
}
