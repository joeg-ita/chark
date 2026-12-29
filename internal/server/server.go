// Package server implements the HTTP API of chark. Every route declares who can call it in
// the table of routes.go; the check is done here, before the handler runs.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/authn"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/ldap"
	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/web"
	"github.com/joeg-ita/chark/pkg/api"
)

// maxBody is the largest JSON request.
const maxBody = 1 << 20

// Options of the server.
type Options struct {
	Store          store.Store
	Auth           *authn.Service
	Jobs           *jobs.Service
	Logger         *slog.Logger
	Plugins        []api.Plugin
	MaxDepth       int // the highest maxDepth of a project
	TrustedProxies []netip.Prefix
	// Ready reports whether the server can work (the database answers).
	Ready func(context.Context) error
	// LoginWindow is what Retry-After says when there are too many login attempts.
	LoginWindow time.Duration
	Metrics     *metrics.Metrics // can be nil
	Web         bool             // serves the pages for the browser
}

// Server is the http.Handler of the API.
type Server struct {
	Options
	mux     *http.ServeMux
	routes  []route
	openAPI []byte
	now     func() time.Time
}

// New creates the server. It fails if a route does not declare its access.
func New(o Options) (*Server, error) {
	s := &Server{Options: o, mux: http.NewServeMux(), now: time.Now}
	s.routes = s.table()
	for _, rt := range s.routes {
		if err := rt.check(); err != nil {
			return nil, err
		}
		s.mux.Handle(rt.method+" "+rt.path, s.handler(rt))
	}
	if o.Web {
		s.mux.Handle("GET "+web.Path, web.Handler())
		s.mux.Handle("GET /{$}", http.RedirectHandler(web.Path, http.StatusSeeOther))
	}
	doc, err := json.Marshal(openAPI(s.routes))
	if err != nil {
		return nil, err
	}
	s.openAPI = doc
	return s, nil
}

// access says who can call a route.
type access int

const (
	accessUnset   access = iota
	accessPublic         // anybody
	accessAny            // any authenticated caller
	accessUser           // any person, not an API key
	accessServer         // who has perm on the server
	accessProject        // who has perm on the project in the path
)

type route struct {
	method, path string
	access       access
	perm         authz.Permission
	summary      string
	in, out      any  // zero values of the body and of the response, nil if none
	upload       any  // zero value of the part "request", if a multipart upload is accepted too
	report       bool // the response is a report, in its own format
	status       int
	query        []string
	handle       func(*request) (any, error)
}

func (rt route) check() error {
	name := rt.method + " " + rt.path
	inPath := strings.HasPrefix(rt.path, api.Prefix+"/projects/{project}")
	switch rt.access {
	case accessPublic, accessAny, accessUser:
		if rt.perm != "" || inPath {
			return fmt.Errorf("route %s: a permission and its access do not match", name)
		}
	case accessServer:
		if !slices.Contains(authz.ServerPermissions, rt.perm) {
			return fmt.Errorf("route %s: %q is not a permission on the server", name, rt.perm)
		}
	case accessProject:
		if !inPath || !slices.Contains(authz.ProjectPermissions, rt.perm) {
			return fmt.Errorf("route %s: %q is not a permission on a project", name, rt.perm)
		}
	default:
		return fmt.Errorf("route %s: access not declared", name)
	}
	return nil
}

// sessionCookie holds the token of a session of the web interface. With this prefix the
// browsers want it to be Secure and only of this host. The localhost counts as secure.
const sessionCookie = "__Host-chark-session"

func (q *request) setSession(token string, expires time.Time) {
	c := &http.Cookie{Name: sessionCookie, Value: token, Path: "/", Expires: expires, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(q.w, c)
}

// crossOrigin refuses what another site makes a browser do.
var crossOrigin = http.NewCrossOriginProtection()

// credential returns the token of the request. The browser adds a cookie by itself, whoever
// writes the page: it counts only for the pages of this server.
func (q *request) credential() (string, error) {
	if h := q.Header.Get("Authorization"); h != "" {
		scheme, token, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return "", authn.ErrUnauthenticated
		}
		return token, nil
	}
	c, err := q.Cookie(sessionCookie)
	if err != nil {
		return "", authn.ErrUnauthenticated
	}
	if err := crossOrigin.Check(q.Request); err != nil {
		return "", fail(http.StatusForbidden, api.CodeForbidden, "a request of another site")
	}
	return c.Value, nil
}

// request is what a handler receives, once authorized.
type request struct {
	*http.Request
	w         http.ResponseWriter
	original  io.ReadCloser // the body without the limit on its size
	id        string
	remote    string
	token     string
	principal authz.Principal
	project   store.Project // for accessProject
}

// apiError is an error with a defined answer.
type apiError struct {
	status int
	code   string
	detail string
}

func (e *apiError) Error() string { return e.code + ": " + e.detail }

func fail(status int, code, detail string) error { return &apiError{status, code, detail} }

func invalid(format string, args ...any) error {
	return fail(http.StatusBadRequest, api.CodeInvalidRequest, fmt.Sprintf(format, args...))
}

var errForbidden = fail(http.StatusForbidden, api.CodeForbidden, "your role does not allow this")

// toAPIError maps the known errors; nil means an internal error.
func toAPIError(err error) *apiError {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae
	}
	if nu, ok := errors.AsType[*authn.NoUserError](err); ok {
		return &apiError{http.StatusForbidden, api.CodeForbidden, nu.Error()}
	}
	if errors.Is(err, gitfetch.ErrURL) || errors.Is(err, image.ErrRef) || errors.Is(err, image.ErrPlatform) { // the text says what is wrong, without quoting the URL
		return &apiError{http.StatusBadRequest, api.CodeInvalidRequest, err.Error()}
	}
	for _, m := range []struct {
		err    error
		status int
		code   string
	}{
		{authn.ErrTooManyAttempts, http.StatusTooManyRequests, api.CodeTooManyAttempts},
		{authn.ErrNoOIDC, http.StatusConflict, api.CodeNotConfigured},
		{authn.ErrNoLDAP, http.StatusConflict, api.CodeNotConfigured},
		{authn.ErrGroup, http.StatusBadRequest, api.CodeInvalidRequest},
		{ldap.ErrUnavailable, http.StatusServiceUnavailable, api.CodeProviderUnavailable},
		{authn.ErrNoPassword, http.StatusConflict, api.CodeConflict},
		{oidc.ErrRequest, http.StatusBadRequest, api.CodeInvalidRequest},
		{oidc.ErrRejected, http.StatusUnauthorized, api.CodeUnauthenticated},
		{oidc.ErrUnavailable, http.StatusServiceUnavailable, api.CodeProviderUnavailable},
		{authn.ErrUnauthenticated, http.StatusUnauthorized, api.CodeUnauthenticated},
		{authn.ErrWeakPassword, http.StatusBadRequest, api.CodeInvalidRequest},
		{authn.ErrInvalidTTL, http.StatusBadRequest, api.CodeInvalidRequest},
		{authn.ErrInvalidRole, http.StatusBadRequest, api.CodeInvalidRequest},
		{store.ErrInvalid, http.StatusBadRequest, api.CodeInvalidRequest},
		{store.ErrNotFound, http.StatusNotFound, api.CodeNotFound},
		{store.ErrConflict, http.StatusConflict, api.CodeConflict},
		{store.ErrLastAdmin, http.StatusConflict, api.CodeLastAdmin},
		{store.ErrInactive, http.StatusConflict, api.CodeKeyInactive},
		{store.ErrProtected, http.StatusForbidden, api.CodeForbidden},
		{store.ErrQueueFull, http.StatusTooManyRequests, api.CodeQueueFull},
		{store.ErrProjectQueue, http.StatusTooManyRequests, api.CodeQueueFull},
		{store.ErrFinished, http.StatusConflict, api.CodeScanFinished},
		{store.ErrActive, http.StatusConflict, api.CodeScanActive},
		{gitfetch.ErrDisabled, http.StatusConflict, api.CodeNotConfigured},
		{gitfetch.ErrHost, http.StatusBadRequest, api.CodeInvalidRequest},
		{image.ErrDisabled, http.StatusConflict, api.CodeNotConfigured},
		{image.ErrHost, http.StatusBadRequest, api.CodeInvalidRequest},
		{gitfetch.ErrRef, http.StatusBadRequest, api.CodeInvalidRequest},
		{jobs.ErrFormat, http.StatusNotFound, api.CodeNotFound},
		{jobs.ErrUploadTooLarge, http.StatusRequestEntityTooLarge, api.CodeTooLarge},
		{jobs.ErrStorageFull, http.StatusServiceUnavailable, api.CodeStorageFull},
		{jobs.ErrInterrupted, http.StatusBadRequest, api.CodeInvalidRequest},
	} {
		if errors.Is(err, m.err) {
			return &apiError{m.status, m.code, m.err.Error()}
		}
	}
	return nil
}

// statusWriter remembers the status, for the log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the original writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type ctxKey struct{}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &statusWriter{ResponseWriter: rw}
	q := &request{id: rand.Text(), remote: s.remoteAddr(r)}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, q))
	q.Request = r
	h, pattern := s.mux.Handler(r)
	w.Header().Set("X-Request-Id", q.id)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	defer func() {
		if p := recover(); p != nil {
			s.Logger.Error("panic", "request", q.id, "error", p, "stack", string(debug.Stack()))
			if w.status == 0 {
				s.problem(w, q, &apiError{http.StatusInternalServerError, api.CodeInternal, ""})
			}
		}
		s.Metrics.Request(pattern, w.status, time.Since(start))
		// The path without the query, and never the headers: they may hold secrets.
		s.Logger.Info("request", "request", q.id, "method", r.Method, "path", r.URL.Path, "status", w.status,
			"duration", time.Since(start).Round(time.Microsecond), "remote", q.remote, "principal", string(q.principal.Kind)+":"+q.principal.ID)
	}()
	if pattern == "" {
		s.unmatched(w, q, h)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// unmatched turns the plain text answers of the mux (404, 405) into problems.
func (s *Server) unmatched(w http.ResponseWriter, q *request, h http.Handler) {
	rec := &headerRecorder{header: http.Header{}}
	h.ServeHTTP(rec, q.Request)
	if rec.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", rec.header.Get("Allow"))
		s.problem(w, q, &apiError{rec.status, api.CodeMethod, ""})
		return
	}
	s.problem(w, q, &apiError{http.StatusNotFound, api.CodeNotFound, "no such path"})
}

type headerRecorder struct {
	header http.Header
	status int
}

func (r *headerRecorder) Header() http.Header         { return r.header }
func (r *headerRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *headerRecorder) WriteHeader(code int)        { r.status = code }

func (s *Server) handler(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.Context().Value(ctxKey{}).(*request)
		q.Request, q.w, q.original = r, w, r.Body // with the path values
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		err := s.authorize(rt, q)
		var out any
		if err == nil {
			out, err = rt.handle(q)
		}
		if ae := toAPIError(err); err != nil && ae != nil && ae.status == http.StatusForbidden && r.Method != http.MethodGet {
			ev := s.event(q, "request.denied", "route", rt.method+" "+rt.path)
			ev.Outcome = store.OutcomeDenied
			if aerr := s.Store.AppendAudit(r.Context(), ev); aerr != nil {
				s.Logger.Error("recording a denied request", "request", q.id, "error", aerr)
			}
		}
		if err != nil {
			s.error(w, q, err)
			return
		}
		status := rt.status
		if status == 0 {
			status = http.StatusOK
		}
		switch v := out.(type) {
		case nil:
			w.WriteHeader(status)
			return
		case raw:
			s.raw(w, status, v)
			return
		}
		s.json(w, q, "application/json", status, out)
	})
}

// authorize fills the principal and the project of the request, or returns why it is refused.
func (s *Server) authorize(rt route, q *request) error {
	if rt.access == accessPublic {
		return nil
	}
	token, err := q.credential()
	if err != nil {
		return err
	}
	p, err := s.Auth.Authenticate(q.Context(), token)
	if err != nil {
		return err
	}
	q.principal, q.token = p, token
	switch rt.access {
	case accessAny:
		return nil
	case accessUser:
		if p.Kind == authz.KindUser {
			return nil
		}
	case accessServer:
		if authz.Can(p, rt.perm, nil) {
			return nil
		}
	case accessProject:
		pr, err := s.Store.ProjectBySlug(q.Context(), q.PathValue("project"))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		// The same answer for a project that does not exist and one the caller cannot see.
		if err != nil || !authz.Can(p, authz.ProjectRead, pr.Authz()) {
			return fail(http.StatusNotFound, api.CodeNotFound, "no such project")
		}
		if authz.Can(p, rt.perm, pr.Authz()) {
			q.project = pr
			return nil
		}
		if authz.Can(p, rt.perm, &authz.Project{ID: pr.ID}) {
			return fail(http.StatusConflict, api.CodeArchived, "the project is archived and cannot be changed")
		}
	}
	return errForbidden
}

func (s *Server) error(w http.ResponseWriter, q *request, err error) {
	ae := toAPIError(err)
	if ae == nil {
		s.Logger.Error("request failed", "request", q.id, "error", err)
		ae = &apiError{http.StatusInternalServerError, api.CodeInternal, ""}
	}
	switch ae.code {
	case api.CodeUnauthenticated:
		w.Header().Set("WWW-Authenticate", "Bearer")
	case api.CodeQueueFull, api.CodeStorageFull:
		w.Header().Set("Retry-After", "30")
	case api.CodeTooManyAttempts:
		w.Header().Set("Retry-After", strconv.Itoa(int(s.LoginWindow.Seconds())))
	}
	s.problem(w, q, ae)
}

func (s *Server) problem(w http.ResponseWriter, q *request, e *apiError) {
	s.json(w, q, "application/problem+json", e.status, api.Problem{Type: "about:blank", Title: http.StatusText(e.status),
		Status: e.status, Code: e.code, Detail: e.detail, RequestID: q.id})
}

func (s *Server) json(w http.ResponseWriter, q *request, contentType string, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		s.Logger.Error("encoding a response", "request", q.id, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n')) // the client may be gone
}

// decode reads the JSON body into v, refusing unknown fields and trailing data.
func (q *request) decode(v any) error {
	if mt, _, err := mime.ParseMediaType(q.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return fail(http.StatusUnsupportedMediaType, api.CodeMediaType, "the body must be application/json")
	}
	return decodeJSON(q.Body, v)
}

func decodeJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); err == io.EOF {
			return nil
		}
		if err == nil {
			err = errors.New("more than one JSON value")
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return fail(http.StatusRequestEntityTooLarge, api.CodeTooLarge, fmt.Sprintf("the body is over %d bytes", tooLarge.Limit))
	}
	return invalid("invalid body: %v", err)
}

// remoteAddr returns the address of the client. X-Forwarded-For is read from the right, as
// long as the addresses are those of trusted proxies: the rest can be forged.
func (s *Server) remoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trusted(host); i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		host = a.Unmap().String()
	}
	return host
}

func (s *Server) trusted(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && slices.ContainsFunc(s.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}
