package server

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

var (
	slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	notInSlug   = regexp.MustCompile(`[^a-z0-9]+`)
)

func checkSlug(slug string) error {
	if !slugPattern.MatchString(slug) {
		return invalid("the name of a target has at most 63 lower-case letters, digits and dashes: %q", slug)
	}
	return nil
}

// slugOf derives the name of a target from that of what is scanned ("App.jar" -> "app"). That
// of an image ("shop:1.2" -> "shop-image") is not the one of its repository, which often has the
// same name: their results have nothing in common.
func slugOf(kind, name string) string {
	s := strings.ToLower(name)
	if kind == store.KindImage {
		s, _, _ = strings.Cut(s, ":")
		s = s[:min(len(s), 57)] + "-image"
	}
	if i := strings.LastIndexByte(s, '.'); kind == store.KindFile && i > 0 {
		s = strings.TrimSuffix(s[:i], ".tar")
	}
	s = strings.Trim(notInSlug.ReplaceAllString(s, "-"), "-")
	return strings.TrimRight(s[:min(len(s), 63)], "-")
}

func toTarget(t store.Target) api.Target {
	out := api.Target{Slug: t.Slug, Name: t.Name, CreatedAt: t.CreatedAt}
	if t.RepoURL != "" {
		out.Repository = &api.GitRepo{URL: t.RepoURL, Ref: t.RepoRef}
	}
	if t.LastScanAt != nil {
		out.LastScan = &api.LastScan{ID: t.LastScanID, Status: string(t.LastScanStatus), CreatedAt: *t.LastScanAt}
	}
	return out
}

// setRepo fills the repository of a target; an empty URL removes it.
func (s *Server) setRepo(t *store.Target, r api.GitRepo) error {
	if r == (api.GitRepo{}) {
		t.RepoURL, t.RepoRef, t.RepoKey = "", "", ""
		return nil
	}
	if _, err := s.Jobs.Git.Check(r.URL, r.Ref); err != nil {
		return err
	}
	t.RepoURL, t.RepoRef, t.RepoKey = r.URL, r.Ref, gitfetch.Key(r.URL)
	return nil
}

func (s *Server) listTargets(q *request) (any, error) {
	p, err := q.page()
	if err != nil {
		return nil, err
	}
	ts, err := s.Store.ListTargets(q.Context(), q.project.ID, p)
	return api.TargetList{Items: convert(ts, toTarget), NextCursor: next(p, len(ts), func() string { return ts[len(ts)-1].Slug })}, err
}

func (s *Server) getTarget(q *request) (any, error) {
	t, err := s.Store.Target(q.Context(), q.project.ID, q.PathValue("target"))
	return toTarget(t), err
}

func (s *Server) targetEvent(q *request, action string, t store.Target) store.AuditEvent {
	ev := s.event(q, action, "target", t.Slug)
	ev.Details = map[string]string{"slug": t.Slug}
	if t.RepoURL != "" {
		ev.Details["url"], ev.Details["ref"] = t.RepoURL, t.RepoRef
	}
	return ev
}

func (s *Server) createTarget(q *request) (any, error) {
	var in api.CreateTargetRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if err := checkSlug(in.Slug); err != nil {
		return nil, err
	}
	t := store.Target{ProjectID: q.project.ID, Slug: in.Slug, Name: in.Name, CreatedAt: s.now()}
	if t.Name == "" {
		t.Name = t.Slug
	}
	if in.Repository != nil {
		if err := s.setRepo(&t, *in.Repository); err != nil {
			return nil, err
		}
	}
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		t, err = tx.CreateTarget(ctx, t)
		return s.targetEvent(q, "target.create", t), err
	})
	return toTarget(t), err
}

func (s *Server) updateTarget(q *request) (any, error) {
	var in api.UpdateTargetRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	var t store.Target
	err := s.change(q, func(ctx context.Context, tx store.Store) (ev store.AuditEvent, err error) {
		if t, err = tx.Target(ctx, q.project.ID, q.PathValue("target")); err != nil {
			return ev, err
		}
		if in.Name != nil {
			t.Name = *in.Name
		}
		if in.Repository != nil {
			if err := s.setRepo(&t, *in.Repository); err != nil {
				return ev, err
			}
		}
		t, err = tx.UpdateTarget(ctx, t)
		return s.targetEvent(q, "target.update", t), err
	})
	return toTarget(t), err
}

func (s *Server) deleteTarget(q *request) (any, error) {
	slug := q.PathValue("target")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.targetEvent(q, "target.delete", store.Target{Slug: slug}), tx.DeleteTarget(ctx, q.project.ID, slug)
	})
}

// registered fills the URL of a scan that names only its target.
func (s *Server) registered(ctx context.Context, projectID string, in *api.GitScanRequest) error {
	if in.Git == nil {
		in.Git = &api.GitRepo{}
	}
	if in.Git.URL != "" || in.Target == "" {
		return nil
	}
	t, err := s.Store.Target(ctx, projectID, in.Target)
	if err != nil {
		return noTarget(err)
	}
	if t.RepoURL == "" {
		return fail(http.StatusConflict, api.CodeConflict, "the target has no repository: upload something, or set one")
	}
	in.Git.URL = t.RepoURL
	if in.Git.Ref == "" {
		in.Git.Ref = t.RepoRef
	}
	return nil
}

func noTarget(err error) error {
	if ae := toAPIError(err); ae != nil && ae.status == http.StatusNotFound {
		return fail(http.StatusNotFound, api.CodeNotFound, "no such target")
	}
	return err
}

// assign finds the target of a scan, or adds it to the project. slug is what the caller
// asked for, "" to derive it.
func (s *Server) assign(ctx context.Context, tx store.Store, q *request, sc *store.Scan, slug string) error {
	t := store.Target{ProjectID: q.project.ID, Slug: slug, Name: sc.Name, CreatedAt: sc.CreatedAt}
	if sc.Kind == store.KindGit {
		// Without the ref: that of one scan is not the one to use for the next.
		t.RepoURL, t.RepoKey = sc.GitURL, gitfetch.Key(sc.GitURL)
	}
	if slug == "" {
		if t.RepoKey != "" {
			found, err := tx.TargetByRepo(ctx, t.ProjectID, t.RepoKey, sc.GitRef)
			if err == nil {
				sc.TargetID = found.ID
				return nil
			}
			if ae := toAPIError(err); ae == nil || ae.status != http.StatusNotFound {
				return err
			}
		}
		if t.Slug = slugOf(sc.Kind, sc.Name); t.Slug == "" {
			return invalid("no name for a target can be derived from %q: set target", sc.Name)
		}
	}
	got, created, err := tx.EnsureTarget(ctx, t)
	if err != nil {
		return err
	}
	if created {
		if err := tx.AppendAudit(ctx, s.targetEvent(q, "target.create", got)); err != nil {
			return err
		}
	} else if t.RepoKey != "" && got.RepoKey != t.RepoKey {
		return fail(http.StatusConflict, api.CodeConflict, "the target "+got.Slug+" is not this repository: choose another name for the target")
	}
	sc.TargetID = got.ID
	return nil
}
