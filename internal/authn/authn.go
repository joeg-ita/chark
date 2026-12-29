// Package authn establishes who is calling: passwords and sessions for people, API keys for
// automation. What the caller can do is decided by package authz.
package authn

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/ldap"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

var (
	// ErrUnauthenticated is the only answer to wrong credentials: it does not say whether
	// the user exists, is disabled or the token has expired.
	ErrUnauthenticated = errors.New("invalid credentials")
	// ErrTooManyAttempts: the login is blocked until the window ends.
	ErrTooManyAttempts = errors.New("too many login attempts, try again later")
	// ErrInvalidTTL: the requested duration of an API key is out of range.
	ErrInvalidTTL = errors.New("invalid API key duration")
	// ErrInvalidRole: the role cannot be given to an API key.
	ErrInvalidRole = errors.New("an API key can only be scanner or viewer")
	// ErrNoOIDC: the server has no identity provider.
	ErrNoOIDC = errors.New("the server has no identity provider: log in with a password")
	// ErrNoPassword: the password of the user is not here.
	ErrNoPassword = errors.New("this user logs in with the identity provider or with the directory, and has no password here")
	// ErrNoLDAP: the server has no directory.
	ErrNoLDAP = errors.New("the server has no LDAP directory")
	// ErrGroup: the name of a group is not in the form source:name.
	ErrGroup = errors.New("a group is written oidc:NAME or ldap:NAME")
)

// NoUserError: the provider says who the person is, but they are not a user of the server.
type NoUserError struct{ Username string }

func (e *NoUserError) Error() string {
	if e.Username == "" {
		return "the identity provider gave no usable username, and the person is not known yet: ask an administrator"
	}
	return fmt.Sprintf("no enabled user of the server corresponds to %q of the identity provider: ask an administrator", e.Username)
}

// Audit actions recorded by this package.
const (
	ActionLogin          = "auth.login"
	ActionPasswordChange = "auth.password"
	// ActionSessionEnd: the directory no longer has the person.
	ActionSessionEnd = "auth.session.end"
)

// Config holds the durations and limits.
type Config struct {
	SessionTTL    time.Duration
	KeyDefaultTTL time.Duration
	KeyMaxTTL     time.Duration
	// LoginWindow, UserAttempts, AddrAttempts: failed logins allowed in a window for a
	// username and for a remote address.
	LoginWindow  time.Duration
	UserAttempts int
	AddrAttempts int
	Password     Params
	// PasswordParallel is how many passwords are hashed at once.
	PasswordParallel int
	// OIDC is the identity provider, if there is an issuer.
	OIDC oidc.Config
	// LDAP is the directory, if there is a URL.
	LDAP ldap.Config
}

// DefaultConfig returns the defaults of chark-server.yml.
func DefaultConfig() Config {
	return Config{
		SessionTTL:       12 * time.Hour,
		KeyDefaultTTL:    90 * 24 * time.Hour,
		KeyMaxTTL:        365 * 24 * time.Hour,
		LoginWindow:      15 * time.Minute,
		UserAttempts:     10,
		AddrAttempts:     50,
		Password:         DefaultParams,
		PasswordParallel: 4,
	}
}

// Service authenticates the callers and issues their credentials.
type Service struct {
	store  store.Store
	cfg    Config
	logger *slog.Logger
	hasher *hasher
	// dummy is verified for unknown users, so that they take as long as known ones.
	dummy string
	now   func() time.Time
	oidc  *oidc.Provider  // nil if there is none
	ldap  *ldap.Directory // nil if there is none
}

// New creates the service.
func New(st store.Store, cfg Config, logger *slog.Logger) (*Service, error) {
	h := newHasher(cfg.Password, max(cfg.PasswordParallel, 1))
	dummy, err := h.hash(randomHex(secretLen))
	if err != nil {
		return nil, err
	}
	s := &Service{store: st, cfg: cfg, logger: logger, hasher: h, dummy: dummy, now: time.Now}
	if cfg.OIDC.Issuer != "" {
		s.oidc = oidc.New(cfg.OIDC)
	}
	if cfg.LDAP.URL != "" {
		if s.ldap, err = ldap.New(cfg.LDAP); err != nil {
			return nil, fmt.Errorf("auth.ldap: %w", err)
		}
	}
	return s, nil
}

// HashPassword checks a new password and returns the value to store.
func (s *Service) HashPassword(password string) (string, error) { return s.hasher.hash(password) }

// maxUsername is the longest username accepted by the store.
const maxUsername = 100

// NormalizeUsername returns the form in which usernames are stored.
func NormalizeUsername(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Login verifies a password, that is here or in the directory, and opens a session. The token
// is returned only here, with the name of the user, which in the directory can be found with
// something else.
func (s *Service) Login(ctx context.Context, typed, password, remoteAddr string) (token, username string, expires time.Time, err error) {
	username = NormalizeUsername(typed)
	if len(username) > maxUsername || !utf8.ValidString(username) || strings.ContainsRune(username, 0) {
		username = "(invalid)" // it cannot exist: do not store what was sent
	}
	u, err := s.checkPassword(ctx, username, password, remoteAddr)
	if errors.Is(err, errElsewhere) {
		var p ldap.Person
		p, err = s.ldap.Login(username, password)
		switch {
		case errors.Is(err, ldap.ErrRejected):
			err = ErrUnauthenticated
		case err != nil:
			s.logger.Warn("login with the directory", "error", err)
			return "", "", time.Time{}, errors.Join(err, s.audit(ctx, ActionLogin, "", username, remoteAddr, store.OutcomeFailure))
		default:
			c := s.ldap.Config()
			token, username, expires, err = s.enter(ctx, entry{id: store.Identity{Login: store.LoginLDAP, Issuer: ldapIssuer, Subject: p.ID},
				username: usable(p.Username), groups: p.Groups, create: c.CreateUsers, typed: username, remote: remoteAddr})
			if err == nil {
				return token, username, expires, nil
			}
			if _, ok := errors.AsType[*NoUserError](err); ok { // the password was right
				return "", "", time.Time{}, errors.Join(err, s.audit(ctx, ActionLogin, "", username, remoteAddr, store.OutcomeFailure))
			}
		}
	}
	if err == nil {
		token, expires, err = s.openSession(ctx, s.store, u)
	}
	outcome := store.OutcomeSuccess
	switch {
	case errors.Is(err, ErrUnauthenticated):
		outcome = store.OutcomeFailure
	case errors.Is(err, ErrTooManyAttempts):
		outcome = store.OutcomeDenied
	case err != nil:
		return "", "", time.Time{}, err
	}
	if aerr := s.audit(ctx, ActionLogin, u.ID, username, remoteAddr, outcome); aerr != nil {
		return "", "", time.Time{}, aerr
	}
	return token, username, expires, err
}

// ldapIssuer is the issuer of the identities of the directory.
const ldapIssuer = "ldap"

// errElsewhere: the password must be tried on the directory.
var errElsewhere = errors.New("the password is in the directory")

// usable returns the username in the form accepted by the store, or "".
func usable(name string) string {
	if name = NormalizeUsername(name); usernameRE.MatchString(name) {
		return name
	}
	return ""
}

// entry is a person known by the identity provider or by the directory.
type entry struct {
	id            store.Identity
	username      string // "" if it cannot be one here
	groups        []string
	create        bool
	typed, remote string // for the count of the attempts
}

// enter opens a session for a person who proved elsewhere who they are, and notes their groups.
func (s *Service) enter(ctx context.Context, e entry) (token, username string, expires time.Time, err error) {
	username = e.username
	err = s.store.Tx(ctx, func(tx store.Store) error {
		u, created, err := tx.IdentityUser(ctx, e.id, e.username, e.create, s.now())
		if errors.Is(err, store.ErrNotFound) {
			return &NoUserError{Username: e.username}
		}
		if err != nil {
			return err
		}
		username = u.Username // the name here can be different
		if created {
			ev := s.event("user.create", u.ID, username, e.remote, store.OutcomeSuccess)
			ev.Details = map[string]string{"username": username, "login": string(e.id.Login)}
			if err := tx.AppendAudit(ctx, ev); err != nil {
				return err
			}
		}
		if err := tx.SetGroups(ctx, u.ID, e.id.Login, s.usableGroups(u.Username, e.groups)); err != nil {
			return err
		}
		if token, expires, err = s.openSession(ctx, tx, u); err != nil {
			return err
		}
		if err := tx.LoginSucceeded(ctx, "user:"+cmp.Or(e.typed, u.Username), "addr:"+e.remote); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, s.event(ActionLogin, u.ID, u.Username, e.remote, store.OutcomeSuccess))
	})
	if err != nil {
		return "", username, time.Time{}, err
	}
	return token, username, expires, nil
}

const maxGroupName = 500

func validGroup(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= maxGroupName && utf8.ValidString(name) && !strings.ContainsFunc(name, unicode.IsControl)
}

func (s *Service) usableGroups(username string, names []string) []string {
	out := []string{} // nil would be NULL
	for _, n := range names {
		if validGroup(n) {
			out = append(out, n)
		}
	}
	if len(out) < len(names) {
		s.logger.Warn("some names of groups are not valid", "user", username, "count", len(names)-len(out))
	}
	return out
}

// ParseGroup reads the name of a group, written source:name. In a directory the case does not
// count.
func ParseGroup(v string) (store.Group, error) {
	source, name, _ := strings.Cut(v, ":")
	g := store.Group{Source: store.Login(source), Name: strings.TrimSpace(name)}
	if g.Source == store.LoginLDAP {
		g.Name = strings.ToLower(g.Name)
	}
	if !g.Source.External() || !validGroup(g.Name) {
		return store.Group{}, ErrGroup
	}
	return g, nil
}

// HasLDAP reports whether there is a directory.
func (s *Service) HasLDAP() bool { return s.ldap != nil }

// RefreshLDAP reads again the groups of the people of the directory who have a session, and
// ends those of who is no longer there. If the directory does not answer nothing changes.
func (s *Service) RefreshLDAP(ctx context.Context) error {
	if s.ldap == nil {
		return nil
	}
	known, err := s.store.WithSessions(ctx, store.LoginLDAP, s.now())
	if err != nil {
		return err
	}
	byID, ids := map[string]store.Known{}, []string{}
	for _, k := range known {
		byID[k.Subject] = k
		ids = append(ids, k.Subject)
	}
	return s.ldap.Lookup(ids, func(id string, p ldap.Person, gone error) error {
		u := byID[id]
		if gone == nil {
			err := s.store.SetGroups(ctx, u.UserID, store.LoginLDAP, s.usableGroups(u.Username, p.Groups))
			if errors.Is(err, store.ErrNotFound) { // meanwhile the user logs in in another way
				return nil
			}
			return err
		}
		s.logger.Info("session ended: the person is no longer in the directory", "user", u.Username)
		return s.store.Tx(ctx, func(tx store.Store) error {
			if err := tx.EndSessions(ctx, u.UserID); err != nil {
				return err
			}
			ev := s.event(ActionSessionEnd, u.UserID, u.Username, "", store.OutcomeSuccess)
			ev.ActorKind, ev.ActorID, ev.ActorName = string(authz.KindSystem), "", "chark-server"
			ev.Details = map[string]string{"username": u.Username}
			return tx.AppendAudit(ctx, ev)
		})
	})
}

func (s *Service) openSession(ctx context.Context, st store.Store, u store.User) (string, time.Time, error) {
	token, hash := newSessionToken()
	now := s.now()
	expires := now.Add(s.cfg.SessionTTL)
	err := st.CreateSession(ctx, store.Session{TokenHash: hash, UserID: u.ID, CreatedAt: now, ExpiresAt: expires}, u)
	if errors.Is(err, store.ErrNotFound) { // disabled, or password changed meanwhile
		return "", time.Time{}, ErrUnauthenticated
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

// checkPassword counts the attempt before verifying it, so that parallel requests cannot
// exceed the limits.
func (s *Service) checkPassword(ctx context.Context, username, password, remoteAddr string) (store.User, error) {
	now := s.now()
	uKey, aKey := "user:"+username, "addr:"+remoteAddr
	for _, l := range []struct {
		key string
		max int
	}{{aKey, s.cfg.AddrAttempts}, {uKey, s.cfg.UserAttempts}} {
		n, err := s.store.CountLogin(ctx, l.key, s.cfg.LoginWindow, now)
		if err != nil {
			return store.User{}, err
		}
		if n > l.max {
			return store.User{}, ErrTooManyAttempts
		}
	}
	u, err := s.store.UserByName(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.User{}, err
	}
	if s.ldap != nil && (err != nil || u.Login == store.LoginLDAP) {
		// A name that is here with a password never goes to the directory.
		return store.User{}, errElsewhere
	}
	known := err == nil && u.Login == store.LoginPassword
	hash := s.dummy
	if known {
		hash = u.PasswordHash
	}
	ok, err := s.hasher.verify(password, hash)
	if err != nil {
		return store.User{}, fmt.Errorf("user %s: %w", username, err)
	}
	if !ok || !known || u.DisabledAt != nil {
		return store.User{}, ErrUnauthenticated
	}
	return u, s.store.LoginSucceeded(ctx, uKey, aKey)
}

// OIDC describes the identity provider to the clients.
func (s *Service) OIDC(ctx context.Context) (api.OIDC, error) {
	if s.oidc == nil {
		return api.OIDC{}, ErrNoOIDC
	}
	ep, err := s.oidc.AuthorizationEndpoint(ctx)
	if err != nil {
		s.logger.Warn("identity provider", "error", err)
		return api.OIDC{}, err
	}
	c := s.oidc.Config()
	return api.OIDC{AuthorizationEndpoint: ep, ClientID: c.ClientID, Scopes: s.oidc.Scopes(), RedirectPort: c.RedirectPort, WebRedirect: c.WebRedirect}, nil
}

// HasOIDC reports whether there is an identity provider.
func (s *Service) HasOIDC() bool { return s.oidc != nil }

// usernameRE is what the store accepts.
var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,99}$`)

// LoginOIDC opens a session for the person who got a code from the identity provider.
func (s *Service) LoginOIDC(ctx context.Context, in api.OIDCLoginRequest, remoteAddr string) (token, username string, expires time.Time, err error) {
	if s.oidc == nil {
		return "", "", time.Time{}, ErrNoOIDC
	}
	aKey := "addr:" + remoteAddr
	n, err := s.store.CountLogin(ctx, aKey, s.cfg.LoginWindow, s.now())
	if err != nil {
		return "", "", time.Time{}, err
	}
	refuse := func(err error, outcome string) (string, string, time.Time, error) {
		return "", "", time.Time{}, errors.Join(err, s.audit(ctx, ActionLogin, "", username, remoteAddr, outcome))
	}
	if n > s.cfg.AddrAttempts {
		return refuse(ErrTooManyAttempts, store.OutcomeDenied)
	}
	id, err := s.oidc.Exchange(ctx, in)
	if errors.Is(err, oidc.ErrRequest) {
		return "", "", time.Time{}, err
	}
	if err != nil {
		s.logger.Warn("login with the identity provider", "error", err)
		return refuse(err, store.OutcomeFailure)
	}
	username = usable(id.Username)
	cfg := s.oidc.Config()
	if cfg.GroupsClaim != "" && id.Groups == nil {
		s.logger.Warn("the identity provider did not say the groups", "claim", cfg.GroupsClaim, "user", username)
	}
	token, username, expires, err = s.enter(ctx, entry{id: store.Identity{Login: store.LoginOIDC, Issuer: cfg.Issuer, Subject: id.Subject},
		username: username, groups: id.Groups, create: cfg.CreateUsers, remote: remoteAddr})
	if _, ok := errors.AsType[*NoUserError](err); ok {
		return refuse(err, store.OutcomeFailure)
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	return token, username, expires, nil
}

// Logout ends a session.
func (s *Service) Logout(ctx context.Context, token string) error {
	secret, ok := parseSessionToken(token)
	if !ok {
		return ErrUnauthenticated
	}
	if err := s.store.DeleteSession(ctx, hashSecret(secret)); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// ChangePassword lets users change their own password; every session is ended. Guesses of
// the current password count as login attempts.
func (s *Service) ChangePassword(ctx context.Context, p authz.Principal, current, next, remoteAddr string) error {
	if p.Kind != authz.KindUser {
		return ErrUnauthenticated
	}
	hash, err := s.HashPassword(next)
	if err != nil {
		return err
	}
	if u, err := s.store.User(ctx, p.ID); err != nil {
		return err
	} else if u.Login != store.LoginPassword {
		return ErrNoPassword
	}
	if _, err := s.checkPassword(ctx, p.Name, current, remoteAddr); err != nil {
		if errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrTooManyAttempts) {
			return errors.Join(err, s.audit(ctx, ActionPasswordChange, p.ID, p.Name, remoteAddr, store.OutcomeFailure))
		}
		return err
	}
	return s.store.Tx(ctx, func(tx store.Store) error {
		if _, err := tx.UpdateUser(ctx, p.ID, store.UserUpdate{PasswordHash: &hash}, s.now()); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, s.event(ActionPasswordChange, p.ID, p.Name, remoteAddr, store.OutcomeSuccess))
	})
}

func (s *Service) event(action, userID, username, remoteAddr, outcome string) store.AuditEvent {
	return store.AuditEvent{At: s.now(), ActorKind: string(authz.KindUser), ActorID: userID, ActorName: username, Action: action,
		ObjectType: "user", ObjectID: userID, Outcome: outcome, RemoteAddr: remoteAddr}
}

func (s *Service) audit(ctx context.Context, action, userID, username, remoteAddr, outcome string) error {
	return s.store.AppendAudit(ctx, s.event(action, userID, username, remoteAddr, outcome))
}

// Authenticate returns the principal of a bearer token, with its current roles: a change
// of role, a revocation or a disabled user take effect at the next request.
func (s *Service) Authenticate(ctx context.Context, token string) (authz.Principal, error) {
	if secret, ok := parseSessionToken(token); ok {
		return s.sessionPrincipal(ctx, secret)
	}
	if id, secret, ok := parseKeyToken(token); ok {
		return s.keyPrincipal(ctx, id, secret)
	}
	return authz.Principal{}, ErrUnauthenticated
}

func (s *Service) sessionPrincipal(ctx context.Context, secret string) (authz.Principal, error) {
	u, err := s.store.SessionUser(ctx, hashSecret(secret), s.now())
	if err != nil {
		return authz.Principal{}, unauthenticated(err)
	}
	roles, err := s.store.Roles(ctx, u.ID)
	if err != nil {
		return authz.Principal{}, err
	}
	return authz.Principal{Kind: authz.KindUser, ID: u.ID, Name: u.Username, Global: u.GlobalRole, ByGroup: roles.ByGroup, Projects: roles.Projects}, nil
}

func (s *Service) keyPrincipal(ctx context.Context, id, secret string) (authz.Principal, error) {
	k, err := s.store.APIKey(ctx, id)
	if err != nil {
		return authz.Principal{}, unauthenticated(err)
	}
	now := s.now()
	if subtle.ConstantTimeCompare(k.SecretHash, hashSecret(secret)) != 1 || !k.Active(now) {
		return authz.Principal{}, ErrUnauthenticated
	}
	if err := s.store.TouchAPIKey(ctx, id, now); err != nil {
		s.logger.Warn("recording the use of an API key", "key", id, "error", err)
	}
	return authz.Principal{Kind: authz.KindAPIKey, ID: k.ID, Name: k.Name, Projects: map[string]authz.ProjectRole{k.ProjectID: k.Role}}, nil
}

func unauthenticated(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return ErrUnauthenticated
	}
	return err
}

// CreateKey issues an API key on the given store (a transaction, to record the audit event
// with it). ttl 0 means the default. The token is returned only here.
func (s *Service) CreateKey(ctx context.Context, st store.Store, projectID, name string, role authz.ProjectRole, ttl time.Duration, createdBy string) (string, store.APIKey, error) {
	if !role.ValidForKey() {
		return "", store.APIKey{}, ErrInvalidRole
	}
	token, k, err := s.newKey(ttl, createdBy)
	if err != nil {
		return "", store.APIKey{}, err
	}
	k.ProjectID, k.Name, k.Role = projectID, name, role
	if err := st.CreateAPIKey(ctx, k); err != nil {
		return "", store.APIKey{}, err
	}
	return token, k, nil
}

// RotateKey replaces a key with a new one having the same name and role. The old one keeps
// working for grace; with 0 it is revoked at once.
func (s *Service) RotateKey(ctx context.Context, st store.Store, projectID, id string, grace, ttl time.Duration, createdBy string) (string, store.APIKey, error) {
	if grace < 0 || grace > s.cfg.KeyMaxTTL {
		return "", store.APIKey{}, ErrInvalidTTL
	}
	token, k, err := s.newKey(ttl, createdBy)
	if err != nil {
		return "", store.APIKey{}, err
	}
	k, err = st.RotateAPIKey(ctx, projectID, id, k, k.CreatedAt.Add(grace), k.CreatedAt)
	if err != nil {
		return "", store.APIKey{}, err
	}
	return token, k, nil
}

func (s *Service) newKey(ttl time.Duration, createdBy string) (string, store.APIKey, error) {
	if ttl == 0 {
		ttl = s.cfg.KeyDefaultTTL
	}
	if ttl < 0 || ttl > s.cfg.KeyMaxTTL {
		return "", store.APIKey{}, ErrInvalidTTL
	}
	token, id, hash := newKeyToken()
	now := s.now()
	return token, store.APIKey{ID: id, SecretHash: hash, CreatedBy: createdBy, CreatedAt: now, ExpiresAt: now.Add(ttl)}, nil
}

// Cleanup deletes what has expired; to run periodically.
func (s *Service) Cleanup(ctx context.Context) error {
	return s.store.Cleanup(ctx, s.cfg.LoginWindow, s.now())
}
