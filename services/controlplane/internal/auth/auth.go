// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package auth implements local password authentication and browser
// sessions for the control plane (EP-IAM-02, ADR-0019).
//
// Passwords are stored as Argon2id hashes and only for local users.
// Sessions are opaque tokens: the cookie carries 32 random bytes, the
// database keeps their SHA-256. Users, passwords and sessions are global to
// the installation (ADR-0004); requests name the organization they act in. Every failure
// of a login is reported as ErrInvalidCredentials; the real reason is
// logged, never returned.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// CookieName is the session cookie. The __Host- prefix makes browsers
// refuse it unless it is Secure, host-only and scoped to Path=/.
const CookieName = "__Host-bastionos_session"

// CSRFHeader carries the session's CSRF token on state-changing requests.
const CSRFHeader = "X-CSRF-Token"

// Errors returned to callers.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthenticated    = errors.New("not authenticated")
	ErrRateLimited        = errors.New("too many attempts")
)

// ErrPasswordExpired is ErrInvalidCredentials for a user who gave the right
// password, or one of their SSH keys, but has to change their password in
// their directory first. They are told: nobody else could learn it.
var ErrPasswordExpired = fmt.Errorf("%w: the password has to be changed in the directory", ErrInvalidCredentials)

// WaitError is ErrRateLimited for a username held after its failures
// (Config.BlockAfter): Wait is how long its attempts are still refused,
// so the answer can say it (Retry-After) instead of a fixed minute.
type WaitError struct{ Wait time.Duration }

func (e *WaitError) Error() string { return ErrRateLimited.Error() }
func (e *WaitError) Unwrap() error { return ErrRateLimited }

// Config holds the session and sign-in settings. No account is ever
// locked by failures (recette of 2026-12-10): each failure of a username
// is answered more slowly instead (FailureDelay), and from BlockAfter
// failures on its next attempts are refused for a while (BlockFor).
type Config struct {
	IdleTimeout time.Duration
	MaxLifetime time.Duration
	// FailureDelay is how much longer each failed login (or wrong
	// second-factor code) of a user waits before it is answered, up to
	// FailureDelayMax (slowdown); 0 waits nothing.
	FailureDelay    time.Duration
	FailureDelayMax time.Duration
	// BlockAfter is the number of failed logins of a username, from any
	// client address, after which its next attempts are refused for
	// BlockFor, doubled by each further failure up to BlockForMax; 0
	// never refuses them (slowdown.go).
	BlockAfter  int
	BlockFor    time.Duration
	BlockForMax time.Duration
	// CodeBlockAfter is the number of wrong second-factor codes of a user,
	// from any session or address, after which their next ones are refused
	// for CodeBlockFor, again after each further one (BeginCode); 0 never.
	CodeBlockAfter int
	CodeBlockFor   time.Duration
	// AttemptsPerMinute bounds the failed login attempts per client
	// address and replica (a successful one is given back).
	AttemptsPerMinute int
	// HashConcurrency bounds simultaneous Argon2id computations.
	HashConcurrency int
	HashWait        time.Duration
	// RequireAdminMFA makes holders of an administrative role enrol a
	// second factor before using their session (ADR-0022).
	RequireAdminMFA bool
	// RequireAdminKeys makes holders of an administrative role use a
	// security key in the web console (ADR-0062): a code of their
	// authenticator app only lets them register their first key. It needs
	// RequireAdminMFA.
	RequireAdminKeys bool
	// RequireUserMFA makes every user who signs in with a password, or
	// through an identity provider that does not check the second factor
	// itself, enrol one (ADR-0089). A provider set to check it (MFA
	// "provider") is not asked again.
	RequireUserMFA bool
	// PartialLifetime bounds a session waiting for its second factor.
	PartialLifetime time.Duration
}

// DefaultConfig returns the ADR-0019 defaults.
func DefaultConfig() Config {
	return Config{
		IdleTimeout:       30 * time.Minute,
		MaxLifetime:       12 * time.Hour,
		FailureDelay:      500 * time.Millisecond,
		FailureDelayMax:   5 * time.Second,
		BlockAfter:        5,
		BlockFor:          time.Minute,
		BlockForMax:       15 * time.Minute,
		CodeBlockAfter:    15,
		CodeBlockFor:      10 * time.Minute,
		AttemptsPerMinute: 20,
		HashConcurrency:   2,
		HashWait:          5 * time.Second,
		RequireAdminMFA:   true,
		RequireUserMFA:    true,
		PartialLifetime:   10 * time.Minute,
	}
}

// LoadConfig reads BASTION_SESSION_IDLE_TIMEOUT,
// BASTION_SESSION_MAX_LIFETIME, BASTION_MFA_REQUIRE_ADMINS,
// BASTION_MFA_REQUIRE_USERS, BASTION_MFA_REQUIRE_ADMIN_KEYS,
// BASTION_LOGIN_ATTEMPTS_PER_MINUTE, BASTION_LOGIN_BLOCK_AFTER and
// BASTION_LOGIN_BLOCK_MAX over the defaults.
func LoadConfig(l *config.Loader) Config {
	c := DefaultConfig()
	c.RequireAdminMFA = l.Bool("MFA_REQUIRE_ADMINS", c.RequireAdminMFA)
	c.RequireUserMFA = l.Bool("MFA_REQUIRE_USERS", c.RequireUserMFA)
	c.RequireAdminKeys = l.Bool("MFA_REQUIRE_ADMIN_KEYS", c.RequireAdminKeys)
	if c.RequireAdminKeys && !c.RequireAdminMFA {
		l.Fail("BASTION_MFA_REQUIRE_ADMIN_KEYS needs BASTION_MFA_REQUIRE_ADMINS: a security key is added to an authenticator app")
	}
	c.AttemptsPerMinute = l.Int("LOGIN_ATTEMPTS_PER_MINUTE", c.AttemptsPerMinute)
	if c.AttemptsPerMinute < 1 || c.AttemptsPerMinute > 10000 {
		l.Fail("BASTION_LOGIN_ATTEMPTS_PER_MINUTE: need 1 to 10000")
	}
	c.BlockAfter = l.Int("LOGIN_BLOCK_AFTER", c.BlockAfter)
	if c.BlockAfter < 0 || c.BlockAfter > 1000 {
		l.Fail("BASTION_LOGIN_BLOCK_AFTER: need 0 (never) to 1000")
	}
	c.BlockForMax = l.Duration("LOGIN_BLOCK_MAX", c.BlockForMax)
	if c.BlockForMax < c.BlockFor || c.BlockForMax > slowdownForget {
		l.Fail("BASTION_LOGIN_BLOCK_MAX: need 1m to 1h")
	}
	c.IdleTimeout = l.Duration("SESSION_IDLE_TIMEOUT", c.IdleTimeout)
	c.MaxLifetime = l.Duration("SESSION_MAX_LIFETIME", c.MaxLifetime)
	if c.IdleTimeout < time.Minute || c.MaxLifetime < c.IdleTimeout || c.MaxLifetime > 7*24*time.Hour {
		l.Fail("BASTION_SESSION_IDLE_TIMEOUT / BASTION_SESSION_MAX_LIFETIME: need 1m <= idle <= max <= 168h")
	}
	return c
}

// Service authenticates users and manages their sessions.
type Service struct {
	db      *store.DB
	iam     *iam.Store
	cfg     Config
	hasher  *hasher
	limiter *limiter
	slow    slowdown // of passwords, by username
	// codes is slow for second-factor codes, by user: apart, so that failed
	// logins of made-up usernames cannot fill it.
	codes slowdown
	// sleep waits before a refused login (slowdown); tests replace it.
	sleep func(ctx context.Context, d time.Duration)
	log   *slog.Logger
	now   func() time.Time
	// dummy is verified when there is no real hash, so a login costs the
	// same whether or not the account exists.
	dummy string
	// Admin reports whether a user holds an administrative role; nil means
	// nobody does, and no second factor is enforced (RequireAdminMFA,
	// RequireUserMFA): it is set only when seeds can be sealed.
	Admin func(ctx context.Context, user uuid.UUID) (bool, error)
	// External checks the password of a user an external directory owns
	// (ADR-0030). It reports false when none owns the user, who then logs
	// in with a local password. Otherwise a nil error accepts the
	// password and a *directory.Refusal (any error with a Reason) refuses
	// it. nil means no directory.
	External func(ctx context.Context, user uuid.UUID, password string) (bool, error)
	// Present is External for a user who signs in with an SSH key
	// (ADR-0161): whether the directory that owns them still accepts them.
	// nil means no directory.
	Present func(ctx context.Context, user uuid.UUID) (bool, error)
	// RemoteFactor reports whether a second factor checked elsewhere
	// (RADIUS, ADR-0102) is asked of every user who signs in with a
	// password, whether or not they have an authenticator app. nil means
	// none.
	RemoteFactor func(ctx context.Context) (bool, error)
	// Rules are the sign-in rules (ADR-0137); nil means none.
	Rules *signin.Store
}

// refusal is the shape of an external refusal: a reason for the audit
// trail.
type refusal interface {
	error
	RefusalReason() string
}

// methodRefusal is a refusal that names its method ("ldap" otherwise).
type methodRefusal interface {
	RefusalMethod() string
}

// expiredRefusal is a refusal of the right password, or key, of a user who
// has to change their password in the directory first.
type expiredRefusal interface {
	PasswordExpired() bool
}

func passwordExpired(r refusal) bool {
	e, ok := r.(expiredRefusal)
	return ok && e.PasswordExpired()
}

// New returns a service. It computes one hash for timing equalization.
func New(ctx context.Context, db *store.DB, cfg Config, log *slog.Logger) (*Service, error) {
	s := &Service{
		db: db, iam: iam.New(db), cfg: cfg, log: log, now: func() time.Time { return time.Now().UTC() },
		hasher:  newHasher(cfg.HashConcurrency, cfg.HashWait),
		limiter: newLimiter(cfg.AttemptsPerMinute, time.Minute),
		sleep:   wait,
	}
	dummy, err := s.hasher.hash(ctx, rand.Text())
	if err != nil {
		return nil, err
	}
	s.dummy = dummy
	return s, nil
}

// Client describes where a request comes from.
type Client struct {
	Address   string
	UserAgent string
	// Relay is the access relay the request came through (ADR-0043),
	// uuid.Nil from inside. A session opened through a relay is marked
	// with it.
	Relay uuid.UUID
	// Terminal marks a sign-in from an SSH client through the gateway,
	// where no security key can answer (ADR-0062).
	Terminal bool
	// SSH marks a request of the SSH gateway on behalf of an SSH client:
	// the sign-in rules name it client ssh (ADR-0137).
	SSH bool
}

// signInClient is the client the sign-in rules see (ADR-0137).
func (c Client) signInClient() string {
	if c.SSH {
		return signin.ClientSSH
	}
	return signin.ClientConsole
}

// Session is an authenticated browser session.
type Session struct {
	ID            uuid.UUID
	UserID        uuid.UUID
	CSRFToken     string
	CreatedAt     time.Time
	IdleExpiresAt time.Time
	ExpiresAt     time.Time
	// MFAAt is when the second factor was checked; nil for a session
	// opened with a password alone.
	MFAAt *time.Time
	// SecondFactor is how the second factor was checked (a Factor*
	// constant); empty without one, and for sessions older than the
	// column.
	SecondFactor string
	// Method is how the first factor was given ("local", "ldap", "oidc",
	// MethodSSHKey...), kept through the second one.
	Method string
	// RelayID is the access relay the session was opened through
	// (ADR-0043), for its whole life; nil for a session opened inside.
	RelayID *uuid.UUID
	// SignInReview is the review a sign-in rule held the session for
	// (ADR-0137), nil when none did. Until it is approved, the session is
	// in the state MFAApproval.
	SignInReview *uuid.UUID
	// reviewStatus is the status of SignInReview, as of the lookup.
	reviewStatus string
}

// Second-factor states of a session (ADR-0022).
const (
	// MFAComplete: nothing more is needed.
	MFAComplete = "complete"
	// MFAVerify: the user has a TOTP and must give a code.
	MFAVerify = "verify"
	// MFAEnroll: the user is an administrator and must enrol a TOTP.
	MFAEnroll = "enroll"
	// MFAEnrollKey: the user is an administrator who must use a security
	// key and signed in with a code of the app: the session may only
	// register a key (ADR-0062).
	MFAEnrollKey = "enroll_key"
	// MFAApproval: every factor was given, but a sign-in rule holds the
	// session until a reviewer confirms it (ADR-0137): the session may
	// only read its state and its review, or log out.
	MFAApproval = "approval"
)

// How a session's second factor was checked (sessions.second_factor).
const (
	FactorTOTP     = "totp"
	FactorRecovery = "recovery_code"
	FactorWebAuthn = "webauthn"
	FactorProvider = "provider"
	// FactorTerminal is a code typed in an SSH client through the gateway.
	FactorTerminal = "terminal"
	// FactorRADIUS is the code of a token checked by the RADIUS servers
	// (ADR-0102).
	FactorRADIUS = "radius"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	Session Session
	User    iam.User
	// MFA is the session's second-factor state: until it is MFAComplete,
	// the session may only complete it (or log out).
	MFA string
	// Token is the API token the request was made with (ADR-0141), nil
	// for a browser session. Session is then empty: nothing that belongs
	// to a browser session (tickets, second-factor steps) is open to it.
	Token *TokenRef
}

// TokenRef names the API token of a request.
type TokenRef struct {
	ID     uuid.UUID
	Name   string
	Prefix string
}

type credential struct {
	hash      string
	changedAt time.Time
}

// Login checks a local user's password and opens a session. It returns
// the cookie value to set. A successful login does not count against the
// client address's attempt limit. A username refused for its failures
// (Config.BlockAfter) is answered ErrRateLimited at once, even with the
// right password, so that the wait tells nothing.
func (s *Service) Login(ctx context.Context, username, password string, c Client) (string, Principal, error) {
	// Every way of writing one user's name counts as one.
	canonical, err := s.iam.CanonicalUsername(ctx, username)
	if err != nil {
		return "", Principal{}, err
	}
	if canonical == "" {
		// A Windows form that is nobody's (unknown, or claimed by two
		// organizations) canonicalizes to nothing. Key its failures by the
		// typed name, so each counts on its own: a shared key would tell,
		// through its refusal, which names are real.
		canonical = iam.FoldUsername(username)
	}
	key := passwordKey(canonical)
	if d, since := s.slow.blocked(key, s.now()); d > 0 {
		// A password set since the last failure (a reset by an
		// administrator, or the recovery command run in another
		// process) ends the wait: no one guessing can set one.
		user, cred, err := s.lookup(ctx, username)
		if err != nil {
			return "", Principal{}, err
		}
		if cred == nil || !cred.changedAt.After(since) {
			s.log.Warn("login refused: too many failures for this username", "username", truncate(username, 128),
				"client_address", c.Address, "retry_in", d.Round(time.Second).String())
			if err := s.auditBlocked(ctx, key, username, user, cred, c); err != nil {
				return "", Principal{}, err
			}
			return "", Principal{}, &WaitError{Wait: d}
		}
		s.slow.reset(key)
	}
	a, ok := s.Attempt(c)
	if !ok {
		s.log.Warn("login rate limited", "client_address", c.Address)
		return "", Principal{}, ErrRateLimited
	}
	cookie, p, err := s.login(ctx, username, password, c)
	switch {
	case err == nil:
		s.Succeeded(a, 0)
		s.slow.reset(key)
	case errors.Is(err, ErrPasswordExpired): // the right one: no guess
	case errors.Is(err, ErrInvalidCredentials):
		now := s.now()
		d := s.slow.fail(key, now, s.cfg.FailureDelay, s.cfg.FailureDelayMax)
		s.slow.block(key, now, s.cfg.BlockAfter, s.cfg.BlockFor, s.cfg.BlockForMax)
		if d > 0 {
			s.sleep(ctx, d)
		}
	}
	return cookie, p, err
}

// reasonBlocked is the reason of the audit event of attempts refused
// without being checked.
const reasonBlocked = "too_many_failures"

// auditBlocked records that attempts of username are refused without being
// checked: once per wait, so that a client that insists cannot fill the
// audit trail.
func (s *Service) auditBlocked(ctx context.Context, key, username string, user *iam.User, cred *credential, c Client) error {
	if !s.slow.tell(key) {
		return nil
	}
	actor := audit.Actor{Type: audit.ActorAnonymous, Display: truncate(username, 128)}
	if user != nil {
		actor = audit.UserActor(user.ID, user.Username)
	}
	data := map[string]any{"reason": reasonBlocked, "source_ip": c.Address}
	if cred != nil || user == nil {
		data["method"] = "local"
	}
	return s.writeLogin(ctx, audit.Event{
		Schema: audit.LoginFailed, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Failure, Data: relayData(data, c),
	})
}

func (s *Service) login(ctx context.Context, username, password string, c Client) (string, Principal, error) {
	user, cred, err := s.lookup(ctx, username)
	if err != nil {
		return "", Principal{}, err
	}
	// A refused attempt is audited with a reason code; the client is only
	// told that the credentials are invalid.
	failed := func(reason string) audit.Event {
		actor := audit.Actor{Type: audit.ActorAnonymous, Display: truncate(username, 128)}
		if user != nil {
			actor = audit.UserActor(user.ID, user.Username)
		}
		return audit.Event{
			Schema: audit.LoginFailed, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Failure,
			Data: relayData(map[string]any{"method": "local", "reason": strings.ReplaceAll(reason, " ", "_"), "source_ip": c.Address}, c),
		}
	}
	// fail audits a refusal that changed nothing, in its own transaction.
	fail := func(reason string, attrs ...any) (string, Principal, error) {
		s.log.Info("login failed", append([]any{"reason", reason, "client_address", c.Address}, attrs...)...)
		if err := s.writeLogin(ctx, failed(reason)); err != nil {
			return "", Principal{}, err
		}
		return "", Principal{}, ErrInvalidCredentials
	}
	encoded := s.dummy
	if cred != nil {
		encoded = cred.hash
	}
	// Always pay for one verification, so the response time does not tell
	// whether the account exists or has a password.
	ok, rehash, err := s.hasher.verify(ctx, encoded, password)
	if err != nil {
		return "", Principal{}, err
	}
	switch {
	case user == nil:
		return fail("unknown user")
	case user.Status != iam.StatusActive:
		return fail("user disabled", "user_id", user.ID)
	}
	// Through a relay, only an external member of the relay's organization
	// comes in (ADR-0043). Checked before the password is (and after the
	// same work as for any refusal), and answered like a wrong password:
	// from outside, an inside account's password cannot be tried.
	if c.Relay != uuid.Nil {
		_, reason, err := s.RelayCheck(ctx, user.ID, c.Relay)
		if err != nil {
			return "", Principal{}, err
		}
		if reason != "" {
			return fail(reason, "user_id", user.ID, "relay_id", c.Relay)
		}
	} else {
		// From inside, an external member who has a portal is answered
		// like a wrong password too: they come in through their portal.
		only, err := s.PortalOnly(ctx, user.ID)
		if err != nil {
			return "", Principal{}, err
		}
		if only {
			return fail(PortalOnly, "user_id", user.ID)
		}
	}
	// A user a directory owns proves their password to it, never to a
	// local hash: disabled or removed there, they cannot log in here.
	if s.External != nil {
		external, err := s.External(ctx, user.ID, password)
		var r refusal
		switch {
		case errors.As(err, &r):
			// The directory keeps its own lockout: nothing is counted here.
			method := "ldap"
			if m, ok := r.(methodRefusal); ok {
				method = m.RefusalMethod()
			}
			s.log.Info("login failed", "reason", r.RefusalReason(), "client_address", c.Address, "user_id", user.ID, "method", method)
			ev := failed(r.RefusalReason())
			ev.Data["method"] = method
			if err := s.writeLogin(ctx, ev); err != nil {
				return "", Principal{}, err
			}
			if passwordExpired(r) {
				return "", Principal{}, ErrPasswordExpired
			}
			return "", Principal{}, ErrInvalidCredentials
		case err != nil:
			return "", Principal{}, err
		case external:
			return s.loginOpened(ctx, *user, credential{}, "", c, "ldap", fail)
		}
	}
	switch {
	case cred == nil:
		return fail("no local password", "user_id", user.ID)
	case !ok:
		// The failure counter and its audit event commit together.
		if err := s.recordFailure(ctx, user.ID, cred.changedAt, failed("wrong password")); err != nil {
			return "", Principal{}, err
		}
		s.log.Info("login failed", "reason", "wrong password", "client_address", c.Address, "user_id", user.ID)
		return "", Principal{}, ErrInvalidCredentials
	}
	var newHash string
	if rehash {
		if newHash, err = s.hasher.hash(ctx, password); err != nil {
			return "", Principal{}, err
		}
	}
	return s.loginOpened(ctx, *user, *cred, newHash, c, "local", fail)
}

// loginOpened opens the session of a user whose password was accepted by
// method ("local", or "ldap" for a directory).
func (s *Service) loginOpened(ctx context.Context, user iam.User, cred credential, newHash string, c Client, method string,
	fail func(reason string, attrs ...any) (string, Principal, error)) (string, Principal, error) {
	state, err := s.mfaState(ctx, user.ID, Session{}, nil)
	if err != nil {
		return "", Principal{}, err
	}
	// From outside, a password alone is not enough: the user proves a
	// second factor, or sets one up first, through the portal
	// (ADR-0043, amended 2026-12-19).
	if c.Relay != uuid.Nil {
		if state, err = relayState(state); err != nil {
			return fail(relayNoSecondFactor, "user_id", user.ID, "relay_id", c.Relay)
		}
	}
	rule, err := s.signInRule(ctx, user, method, nil, c)
	if err != nil {
		return "", Principal{}, err
	}
	cookie, sess, err := s.openSession(ctx, user, cred.changedAt, newHash, c, state != MFAComplete, method, nil, nil, "", rule)
	switch {
	case errors.Is(err, errPasswordChanged):
		return fail("password changed during login", "user_id", user.ID)
	case errors.Is(err, errUserDisabled):
		return fail("user disabled during login", "user_id", user.ID)
	case err != nil:
		return "", Principal{}, err
	}
	s.log.Info("login succeeded", "user_id", user.ID, "session_id", sess.ID, "client_address", c.Address, "mfa", state, "method", method)
	return cookie, Principal{Session: sess, User: user, MFA: approvalState(state, sess)}, nil
}

// OpenExternal opens the session of user, whom an identity provider has
// just authenticated by method ("oidc"). When delegated, the provider's
// authentication stands for the second factor (MFA delegated to the
// provider); otherwise the BastionOS second factor applies as after a
// password. extra goes into the audit event. A disabled user is
// refused (ErrInvalidCredentials, audited).
func (s *Service) OpenExternal(ctx context.Context, user iam.User, method string, delegated bool, extra map[string]any, c Client) (string, Principal, error) {
	if user.Status != iam.StatusActive {
		return "", Principal{}, s.Refused(ctx, method, "user disabled", &user, "", extra, c)
	}
	if c.Relay != uuid.Nil {
		// Through a relay (ADR-0043), the same rule as with a password:
		// an external member of the relay's organization, not frozen.
		_, reason, err := s.RelayCheck(ctx, user.ID, c.Relay)
		if err != nil {
			return "", Principal{}, err
		}
		if reason != "" {
			return "", Principal{}, s.Refused(ctx, method, reason, &user, "", extra, c)
		}
	} else {
		only, err := s.PortalOnly(ctx, user.ID)
		if err != nil {
			return "", Principal{}, err
		}
		if only {
			return "", Principal{}, s.Refused(ctx, method, PortalOnly, &user, "", extra, c)
		}
	}
	now := s.now()
	state, mfaAt := MFAComplete, &now
	data := map[string]any{}
	for k, v := range extra {
		data[k] = v
	}
	if delegated {
		data["second_factor"] = "provider"
	} else {
		mfaAt = nil
		var err error
		if state, err = s.mfaState(ctx, user.ID, Session{}, nil); err != nil {
			return "", Principal{}, err
		}
		// From outside, without the provider's second factor, the user
		// needs their own, or sets it up first.
		if c.Relay != uuid.Nil {
			if state, err = relayState(state); err != nil {
				return "", Principal{}, s.Refused(ctx, method, relayNoSecondFactor, &user, "", extra, c)
			}
		}
	}
	factor := ""
	if delegated {
		factor = FactorProvider
	}
	rule, err := s.signInRule(ctx, user, method, extra, c)
	if err != nil {
		return "", Principal{}, err
	}
	cookie, sess, err := s.openSession(ctx, user, time.Time{}, "", c, state != MFAComplete, method, mfaAt, data, factor, rule)
	switch {
	case errors.Is(err, errUserDisabled):
		return "", Principal{}, s.Refused(ctx, method, "user disabled during login", &user, "", extra, c)
	case err != nil:
		return "", Principal{}, err
	}
	s.log.Info("login succeeded", "user_id", user.ID, "session_id", sess.ID, "client_address", c.Address, "mfa", state, "method", method)
	return cookie, Principal{Session: sess, User: user, MFA: approvalState(state, sess)}, nil
}

// ErrSSOFirst is ErrInvalidCredentials for a user who holds one of their SSH
// keys but must first sign in to the console through their identity provider
// (ADR-0161).
var ErrSSOFirst = fmt.Errorf("%w: single sign-on needed first", ErrInvalidCredentials)

// MethodSSHKey is the sign-in method of an SSH key (ADR-0161).
const MethodSSHKey = "ssh_key"

// LoginKey opens the session of user, who proved to the SSH gateway that
// they hold one of their registered SSH keys (ADR-0161). The key stands for
// the password only: the second factor, the sign-in rules and the checks of
// a relay apply as after one. A user of a directory must still be there,
// enabled. extra, the key's name and fingerprint, goes into the audit event.
func (s *Service) LoginKey(ctx context.Context, user iam.User, extra map[string]any, c Client) (string, Principal, error) {
	if s.Present != nil && user.Status == iam.StatusActive {
		_, err := s.Present(ctx, user.ID)
		var r refusal
		if errors.As(err, &r) {
			err := s.Refused(ctx, MethodSSHKey, r.RefusalReason(), &user, "", extra, c)
			// What they can do about it; they proved the key.
			switch {
			case !errors.Is(err, ErrInvalidCredentials):
			case r.RefusalReason() == sso.RefusedSSOTooOld:
				err = ErrSSOFirst
			case passwordExpired(r):
				err = ErrPasswordExpired
			}
			return "", Principal{}, err
		} else if err != nil {
			return "", Principal{}, err
		}
	}
	return s.OpenExternal(ctx, user, MethodSSHKey, false, extra, c)
}

// Refused audits a login refused by method for reason (user when known,
// display otherwise) and returns ErrInvalidCredentials.
func (s *Service) Refused(ctx context.Context, method, reason string, user *iam.User, display string, extra map[string]any, c Client) error {
	actor := audit.Actor{Type: audit.ActorAnonymous, Display: truncate(display, 128)}
	if user != nil {
		actor = audit.UserActor(user.ID, user.Username)
	}
	data := relayData(map[string]any{"method": method, "reason": strings.ReplaceAll(reason, " ", "_"), "source_ip": c.Address}, c)
	for k, v := range extra {
		data[k] = v
	}
	s.log.Info("login failed", "reason", reason, "client_address", c.Address, "method", method)
	if err := s.writeLogin(ctx, audit.Event{
		Schema: audit.LoginFailed, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Failure, Data: data,
	}); err != nil {
		return err
	}
	return ErrInvalidCredentials
}

// mfaState returns the second-factor state of sess, a session of user.
// Without a checked second factor: verify when the user has a confirmed
// TOTP (hasTOTP, looked up when nil), enroll when an administrator must
// enrol. With one: enroll_key when an administrator who must use a
// security key gave a code of the app in the console (ADR-0062), until
// this session registers a key (it is then marked FactorWebAuthn);
// complete otherwise.
func (s *Service) mfaState(ctx context.Context, user uuid.UUID, sess Session, hasTOTP *bool) (string, error) {
	if sess.MFAAt != nil {
		if !s.cfg.RequireAdminKeys || (sess.SecondFactor != FactorTOTP && sess.SecondFactor != FactorRADIUS) {
			return MFAComplete, nil
		}
		required, err := s.KeyRequired(ctx, user)
		if err != nil || !required {
			return MFAComplete, err
		}
		return MFAEnrollKey, nil
	}
	if hasTOTP == nil {
		var has bool
		if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL)", user).Scan(&has)
		}); err != nil {
			return "", err
		}
		hasTOTP = &has
	}
	if *hasTOTP {
		return MFAVerify, nil
	}
	if s.RemoteFactor != nil {
		on, err := s.RemoteFactor(ctx)
		if err != nil {
			return "", err
		}
		if on {
			return MFAVerify, nil
		}
	}
	required, err := s.MFARequired(ctx, user)
	if err != nil {
		return "", err
	}
	if required {
		return MFAEnroll, nil
	}
	return MFAComplete, nil
}

// MFARequired reports whether user must keep a second factor: anyone
// while RequireUserMFA is on (ADR-0089), an administrator while
// RequireAdminMFA is on. Sessions whose second factor the identity
// provider checked are complete without asking.
func (s *Service) MFARequired(ctx context.Context, user uuid.UUID) (bool, error) {
	switch {
	case s.Admin == nil:
		return false, nil
	case s.cfg.RequireUserMFA:
		return true, nil
	case !s.cfg.RequireAdminMFA:
		return false, nil
	}
	return s.Admin(ctx, user)
}

// AdminRequired reports whether user must keep a second factor because
// they hold an administrative role (RequireAdminMFA): only those must use
// a security key (ADR-0062).
func (s *Service) AdminRequired(ctx context.Context, user uuid.UUID) (bool, error) {
	if !s.cfg.RequireAdminMFA || s.Admin == nil {
		return false, nil
	}
	return s.Admin(ctx, user)
}

// KeyRequired reports whether user must use a security key in the web
// console: an administrator while RequireAdminKeys is on (ADR-0062).
func (s *Service) KeyRequired(ctx context.Context, user uuid.UUID) (bool, error) {
	if !s.cfg.RequireAdminKeys {
		return false, nil
	}
	return s.AdminRequired(ctx, user)
}

// Attempt is an attempt charged against its client address's limit.
type Attempt struct {
	address string // the limiter's key (limiterKey)
	charged time.Time
}

// Attempt charges an authentication step (a login, a second factor, a
// single sign-on's start or end) against the client address's limit and
// reports whether it is within it.
func (s *Service) Attempt(c Client) (Attempt, bool) {
	key := limiterKey(c.Address)
	charged, ok := s.limiter.allow(key, s.now())
	return Attempt{address: key, charged: charged}, ok
}

// AllowAttempt is Attempt for a step that is never given back.
func (s *Service) AllowAttempt(c Client) bool {
	_, ok := s.Attempt(c)
	return ok
}

// Pending marks a went through as the first step of a sign-in that a later
// step ends (a single sign-on's start, a security key's challenge): when
// the sign-in succeeds, it is given back with it.
func (s *Service) Pending(a Attempt) { s.limiter.pend(a.address, a.charged, s.now()) }

// Succeeded gives back a, the step that ended a sign-in, and up to steps
// earlier steps of it marked Pending, as far as they were charged in the
// current window: only failures hold an address back.
func (s *Service) Succeeded(a Attempt, steps int) {
	s.limiter.refund(a.address, a.charged, steps, s.now())
}

var (
	errPasswordChanged = errors.New("password changed")
	errUserDisabled    = errors.New("user disabled")
)

// lookup returns what exists of the user and their local credential.
func (s *Service) lookup(ctx context.Context, username string) (*iam.User, *credential, error) {
	user, err := s.iam.GetUserByUsername(ctx, username)
	if errors.Is(err, iam.ErrNotFound) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	var cred credential
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT password_hash, changed_at
			FROM local_credentials WHERE user_id = $1`, user.ID).
			Scan(&cred.hash, &cred.changedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return &user, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	return &user, &cred, nil
}

// recordFailure counts a wrong password, for the record only: no number
// of failures locks the account (recette of 2026-12-10); Login slows the
// answer down instead. locked_until is cleared, so that a lock set by an
// earlier version ends with the next attempt.
func (s *Service) recordFailure(ctx context.Context, user uuid.UUID, changedAt time.Time, ev audit.Event) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE local_credentials SET failed_attempts = failed_attempts + 1, locked_until = NULL
			WHERE user_id = $1 AND changed_at = $2`, user, changedAt); err != nil {
			return err
		}
		return appendLogin(ctx, tx, ev)
	})
}

// openSession resets the failure counter, optionally upgrades the hash,
// and inserts the session, in one transaction that only succeeds if the
// password did not change since it was verified. A partial session waits for its second factor and lasts
// PartialLifetime at most.
//
// review, when not nil, is the sign-in rule that holds a complete session
// for a reviewer (ADR-0137): the review is asked in the same transaction.
// A partial session asks nothing yet: the rules decide again when its
// second factor completes.
func (s *Service) openSession(ctx context.Context, u iam.User, changedAt time.Time, newHash string, c Client, partial bool, method string,
	mfaAt *time.Time, extra map[string]any, factor string, review *signin.Rule) (string, Session, error) {
	user := u.ID
	token, sess, err := s.newSession(user, partial, mfaAt)
	sess.SecondFactor, sess.Method = factor, method
	if err != nil {
		return "", Session{}, err
	}
	if c.Relay != uuid.Nil {
		relay := c.Relay
		sess.RelayID = &relay
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// Lock the user row against a concurrent disable: iam.SetUserStatus
		// updates it (conflicting lock) and revokes sessions in the same
		// transaction, so either it waits for this session to exist and
		// revokes it, or this login sees the user disabled.
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1 FOR SHARE", user).Scan(&status); err != nil {
			return err
		}
		if status != iam.StatusActive {
			return errUserDisabled
		}
		// A partial session leaves the failure counter alone: the second
		// factor has not been given yet.
		reset := "failed_attempts = 0, locked_until = NULL,"
		if partial {
			reset = ""
		}
		// A directory checked the password: no local credential takes part.
		if method == "local" {
			tag, err := tx.Exec(ctx, `UPDATE local_credentials SET `+reset+`
					password_hash = CASE WHEN $3 = '' THEN password_hash ELSE $3 END
				WHERE user_id = $1 AND changed_at = $2`, user, changedAt, newHash)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errPasswordChanged
			}
		}
		if review != nil && !partial {
			id, err := s.Rules.OpenReview(ctx, tx, review, signin.Held{User: u, Client: c.signInClient(), ClientAddress: c.Address,
				UserAgent: c.UserAgent, Method: method})
			if err != nil {
				return err
			}
			sess.SignInReview, sess.reviewStatus = &id, signin.ReviewPending
		}
		if err := insertSession(ctx, tx, sess, token, c); err != nil {
			return err
		}
		data := relayData(map[string]any{"method": method, "source_ip": c.Address}, c)
		for k, v := range extra {
			data[k] = v
		}
		if partial {
			data["second_factor"] = "pending"
		}
		if sess.SignInReview != nil {
			data["sign_in_review_id"] = sess.SignInReview.String()
		}
		actor := audit.UserActor(u.ID, u.Username)
		return appendLogin(ctx, tx, audit.Event{
			Schema: audit.LoginSucceeded, Org: store.SystemOrgID, Actor: &actor, SessionID: sess.ID.String(),
			Outcome: audit.Success, Data: data,
		})
	})
	if err != nil {
		return "", Session{}, err
	}
	return base64.RawURLEncoding.EncodeToString(token), sess, nil
}

// newSession draws a session's token and CSRF token and sets its
// deadlines: PartialLifetime for a partial session, MaxLifetime otherwise.
func (s *Service) newSession(user uuid.UUID, partial bool, mfaAt *time.Time) ([]byte, Session, error) {
	token, csrf := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return nil, Session{}, err
	}
	if _, err := rand.Read(csrf); err != nil {
		return nil, Session{}, err
	}
	now := s.now()
	life := s.cfg.MaxLifetime
	if partial {
		life = min(s.cfg.PartialLifetime, life)
	}
	sess := Session{
		ID: uuid.Must(uuid.NewV7()), UserID: user,
		CSRFToken: base64.RawURLEncoding.EncodeToString(csrf),
		CreatedAt: now, ExpiresAt: now.Add(life), MFAAt: mfaAt,
	}
	sess.IdleExpiresAt = minTime(now.Add(s.cfg.IdleTimeout), sess.ExpiresAt)
	return token, sess, nil
}

func insertSession(ctx context.Context, tx pgx.Tx, sess Session, token []byte, c Client) error {
	digest := sha256.Sum256(token)
	_, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, token_hash, csrf_token, created_at,
			last_seen_at, idle_expires_at, expires_at, client_address, user_agent, mfa_at, relay_id, second_factor, sign_in_review_id, method)
		VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), $13, $14)`,
		sess.ID, sess.UserID, digest[:], sess.CSRFToken, sess.CreatedAt, sess.IdleExpiresAt, sess.ExpiresAt,
		truncate(c.Address, 64), truncate(c.UserAgent, 512), sess.MFAAt, sess.RelayID, sess.SecondFactor, sess.SignInReview, sess.Method)
	return err
}

// ErrSessionEnded is returned by CompleteMFA when the partial session was
// revoked or expired meanwhile.
var ErrSessionEnded = errors.New("session ended")

// CompleteMFA replaces the partial session of p by a full one whose second
// factor is checked now, once proof (the use of the code, see package mfa)
// commits in the same transaction. method names the factor for the audit
// trail. It returns the new cookie value.
func (s *Service) CompleteMFA(ctx context.Context, p Principal, c Client, method string,
	proof func(ctx context.Context, tx pgx.Tx) error) (string, Principal, error) {
	now := s.now()
	token, sess, err := s.newSession(p.User.ID, false, &now)
	if err != nil {
		return "", Principal{}, err
	}
	// The full session comes through the same relay as the partial one.
	sess.RelayID = p.Session.RelayID
	sess.SecondFactor, sess.Method = method, p.Session.Method
	if c.Terminal {
		sess.SecondFactor = FactorTerminal
	}
	if sess.RelayID != nil {
		c.Relay = *sess.RelayID
	}
	// The sign-in rules decide again now that every factor is given
	// (ADR-0137): a deny ends the partial session.
	rule, err := s.signInRule(ctx, p.User, sess.Method, nil, c)
	if errors.Is(err, ErrInvalidCredentials) {
		if lerr := s.Logout(ctx, p.Session); lerr != nil {
			return "", Principal{}, lerr
		}
		return "", Principal{}, ErrSessionEnded
	} else if err != nil {
		return "", Principal{}, err
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1 FOR SHARE", p.User.ID).Scan(&status); err != nil {
			return err
		}
		if status != iam.StatusActive {
			return ErrSessionEnded
		}
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2
			WHERE id = $1 AND revoked_at IS NULL AND expires_at > $2 AND idle_expires_at > $2`, p.Session.ID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrSessionEnded
		}
		if err := proof(ctx, tx); err != nil {
			return err
		}
		if rule != nil {
			id, err := s.Rules.OpenReview(ctx, tx, rule, signin.Held{User: p.User, Client: c.signInClient(), ClientAddress: c.Address,
				UserAgent: c.UserAgent, Method: method})
			if err != nil {
				return err
			}
			sess.SignInReview, sess.reviewStatus = &id, signin.ReviewPending
		}
		if _, err := tx.Exec(ctx, `UPDATE local_credentials SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, p.User.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE external_lockouts SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, p.User.ID); err != nil {
			return err
		}
		if err := insertSession(ctx, tx, sess, token, c); err != nil {
			return err
		}
		actor := audit.UserActor(p.User.ID, p.User.Username)
		return appendLogin(ctx, tx, audit.Event{
			Schema: audit.LoginSucceeded, Org: store.SystemOrgID, Actor: &actor, SessionID: sess.ID.String(),
			Outcome: audit.Success, Data: relayData(map[string]any{"method": sess.Method, "second_factor": method,
				"replaces_session": p.Session.ID.String(), "source_ip": c.Address}, c),
		})
	})
	if err != nil {
		return "", Principal{}, err
	}
	s.log.Info("second factor completed", "user_id", p.User.ID, "session_id", sess.ID, "method", method)
	s.CodeAccepted(p)
	next := Principal{Session: sess, User: p.User}
	if next.MFA, err = s.mfaState(ctx, p.User.ID, sess, nil); err != nil {
		return "", Principal{}, err
	}
	next.MFA = approvalState(next.MFA, sess)
	return base64.RawURLEncoding.EncodeToString(token), next, nil
}

// BeginCode asks to check a second-factor code of the user of p. From
// Config.CodeBlockAfter wrong codes on, whatever the client addresses and the
// sessions, the user's next codes are refused for a while (*WaitError),
// the right one too, without being checked: as for passwords (Login). When
// it returns no error, the caller calls release once the code is checked
// and, if it was wrong, SecondFactorFailed has returned.
func (s *Service) BeginCode(p Principal, c Client) (release func(), err error) {
	key := codeKey(p.User.ID)
	if d := s.codes.admit(key, s.now(), s.cfg.CodeBlockAfter); d > 0 {
		s.log.Warn("second factor refused: too many wrong codes for this user", "user_id", p.User.ID,
			"client_address", c.Address, "retry_in", d.Round(time.Second).String())
		return nil, &WaitError{Wait: d}
	}
	return func() { s.codes.release(key) }, nil
}

// CodeAccepted forgets the wrong codes of the user of p after a right one.
// CompleteMFA does it by itself.
func (s *Service) CodeAccepted(p Principal) { s.codes.reset(codeKey(p.User.ID)) }

// SecondFactorFailed records a wrong code given by the session of p and
// answers it more slowly than the previous one, like a wrong password: no
// number of wrong codes locks the account (recette of 2026-12-10), but from
// Config.CodeBlockAfter on the user's next codes wait (BeginCode). The count is
// kept by user, so that opening another session with the password does not
// start it again.
func (s *Service) SecondFactorFailed(ctx context.Context, p Principal, c Client) error {
	now := s.now()
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE local_credentials SET failed_attempts = failed_attempts + 1, locked_until = NULL
			WHERE user_id = $1`, p.User.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			// No local credential (a directory user): the code is still
			// checked here, so it is counted here.
			if _, err := tx.Exec(ctx, `INSERT INTO external_lockouts AS l (user_id, failed_attempts)
					VALUES ($1, 1)
				ON CONFLICT (user_id) DO UPDATE SET failed_attempts = l.failed_attempts + 1, locked_until = NULL`, p.User.ID); err != nil {
				return err
			}
		}
		actor := audit.UserActor(p.User.ID, p.User.Username)
		return appendLogin(ctx, tx, audit.Event{
			Schema: audit.LoginFailed, Org: store.SystemOrgID, Actor: &actor, SessionID: p.Session.ID.String(),
			Outcome: audit.Failure, Data: map[string]any{"method": p.Session.Method, "reason": "wrong_code", "source_ip": c.Address},
		})
	})
	if err == nil {
		key := codeKey(p.User.ID)
		d := s.codes.fail(key, now, s.cfg.FailureDelay, s.cfg.FailureDelayMax)
		s.codes.block(key, now, s.cfg.CodeBlockAfter, s.cfg.CodeBlockFor, s.cfg.CodeBlockFor)
		if d > 0 {
			s.sleep(ctx, d)
		}
	}
	return err
}

// Authenticate resolves a session cookie value. Expired, revoked or
// malformed sessions, and sessions of disabled users, return
// ErrUnauthenticated.
func (s *Service) Authenticate(ctx context.Context, cookie string) (Principal, error) {
	token, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(token) != 32 {
		return Principal{}, ErrUnauthenticated
	}
	digest := sha256.Sum256(token)
	return s.principal(ctx, "s.token_hash = $1 AND s.relay_id IS NULL", digest[:])
}

// AuthenticateGateway is Authenticate for the gateway's own sign-in: the
// session may have been opened through a relay (Principal.Session.RelayID),
// which the caller checks. Every other caller uses Authenticate, which
// never accepts such a session (ADR-0043).
func (s *Service) AuthenticateGateway(ctx context.Context, cookie string) (Principal, error) {
	token, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(token) != 32 {
		return Principal{}, ErrUnauthenticated
	}
	digest := sha256.Sum256(token)
	return s.principal(ctx, "s.token_hash = $1", digest[:])
}

// AuthenticateRelay is Authenticate for a console request that came
// through relay: only a session opened through that relay is accepted
// (ADR-0043). The caller checks that its user may still work through it
// (RelayCheck).
func (s *Service) AuthenticateRelay(ctx context.Context, cookie string, relay uuid.UUID) (Principal, error) {
	p, err := s.AuthenticateGateway(ctx, cookie)
	if err != nil {
		return Principal{}, err
	}
	if p.Session.RelayID == nil || *p.Session.RelayID != relay {
		return Principal{}, ErrUnauthenticated
	}
	return p, nil
}

// AuthenticateTicketSession is AuthenticateSession for the redemption of
// a terminal ticket: the session may have been opened through a relay
// (Principal.Session.RelayID), which the caller compares with the relay
// the browser came through.
func (s *Service) AuthenticateTicketSession(ctx context.Context, id uuid.UUID) (Principal, error) {
	return s.principal(ctx, "s.id = $1", id)
}

// AuthenticateSession returns the principal of the session with this ID,
// as Authenticate does for its cookie: a revoked or expired session, or
// one of a disabled user, is ErrUnauthenticated. It counts as activity of
// the session. A terminal ticket (EP-SSH-02) is bound to the session that
// asked for it.
func (s *Service) AuthenticateSession(ctx context.Context, id uuid.UUID) (Principal, error) {
	return s.principal(ctx, "s.id = $1 AND s.relay_id IS NULL", id)
}

// principal reads the open session that matches cond on arg ($1).
func (s *Service) principal(ctx context.Context, cond string, arg any) (Principal, error) {
	now := s.now()
	var p Principal
	var hasTOTP, portalOnly bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var lastSeen time.Time
		err := tx.QueryRow(ctx, `SELECT s.id, s.user_id, s.csrf_token, s.created_at, s.idle_expires_at, s.expires_at, s.last_seen_at,
				s.mfa_at, EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = s.user_id AND t.confirmed_at IS NOT NULL), s.relay_id,
				CASE WHEN s.relay_id IS NULL THEN bastionos_user_portal_only(s.user_id) ELSE false END,
				COALESCE(s.second_factor, ''), s.method, s.sign_in_review_id,
				CASE WHEN r.status = 'pending' AND r.expires_at <= $2 THEN 'expired' ELSE COALESCE(r.status, '') END
			FROM sessions s JOIN users u ON u.id = s.user_id AND u.status = 'active'
				LEFT JOIN sign_in_reviews r ON r.id = s.sign_in_review_id
			WHERE `+cond+` AND s.revoked_at IS NULL AND s.expires_at > $2 AND s.idle_expires_at > $2`, // #nosec G202 -- cond is one of the constant conditions of this file, its value bound as $1
			arg, now).
			Scan(&p.Session.ID, &p.Session.UserID, &p.Session.CSRFToken, &p.Session.CreatedAt,
				&p.Session.IdleExpiresAt, &p.Session.ExpiresAt, &lastSeen, &p.Session.MFAAt, &hasTOTP, &p.Session.RelayID, &portalOnly, &p.Session.SecondFactor, &p.Session.Method,
				&p.Session.SignInReview, &p.Session.reviewStatus)
		if err != nil {
			return err
		}
		// A session opened inside by an external member who has a portal
		// (opened before the portal, or before they were marked external)
		// ends (ADR-0043, amended 2026-12-19).
		if portalOnly {
			return pgx.ErrNoRows
		}
		if now.Sub(lastSeen) < s.refreshInterval() {
			return nil
		}
		p.Session.IdleExpiresAt = minTime(now.Add(s.cfg.IdleTimeout), p.Session.ExpiresAt)
		_, err = tx.Exec(ctx, `UPDATE sessions SET last_seen_at = $2, idle_expires_at = $3 WHERE id = $1`,
			p.Session.ID, now, p.Session.IdleExpiresAt)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrUnauthenticated
	} else if err != nil {
		return Principal{}, err
	}
	if p.User, err = s.iam.GetUser(ctx, p.Session.UserID); err != nil {
		return Principal{}, err
	}
	// Recomputed on every request, so that a role granted during a session
	// opened without a second factor requires one at once.
	if p.MFA, err = s.mfaState(ctx, p.User.ID, p.Session, &hasTOTP); err != nil {
		return Principal{}, err
	}
	// Through a portal, a session without a checked second factor is
	// complete only once its user proved one (ADR-0043).
	if p.Session.RelayID != nil && p.Session.MFAAt == nil {
		if p.MFA, err = relayState(p.MFA); err != nil {
			return Principal{}, ErrUnauthenticated
		}
	}
	p.MFA = approvalState(p.MFA, p.Session)
	return p, nil
}

// Logout revokes the session.
func (s *Service) Logout(ctx context.Context, sess Session) error {
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, sess.ID, s.now())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.Logout, Org: store.SystemOrgID, SessionID: sess.ID.String(), Outcome: audit.Success,
		})
	})
	if err == nil {
		s.log.Info("logout", "user_id", sess.UserID, "session_id", sess.ID)
	}
	return err
}

// SetPassword sets a user's local password after checking the policy,
// unlocks the account and revokes all of its sessions, with the database
// connection tokens and terminal tickets they handed out, its API tokens
// and its SSH keys.
func (s *Service) SetPassword(ctx context.Context, user iam.User, password string) error {
	if err := CheckPolicy(user.Username, password); err != nil {
		return err
	}
	encoded, err := s.hasher.hash(ctx, password)
	if err != nil {
		return err
	}
	now := s.now()
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO local_credentials (user_id, password_hash, changed_at, failed_attempts, locked_until)
			VALUES ($1, $2, $3, 0, NULL)
			ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash,
				changed_at = EXCLUDED.changed_at, failed_attempts = 0, locked_until = NULL`,
			user.ID, encoded, now)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, user.ID, now)
		if err != nil {
			return err
		}
		tokens, tickets, err := iam.RevokeConnectionTokens(ctx, tx, user.ID, now)
		if err != nil {
			return err
		}
		// A new password ends the user's API tokens too (ADR-0141): a
		// reset follows a doubt about the account.
		apiTokens, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, user.ID, now)
		if err != nil {
			return err
		}
		// And the SSH keys that stood for the old one (ADR-0161).
		sshKeys, err := tx.Exec(ctx, "DELETE FROM user_ssh_keys WHERE user_id = $1", user.ID)
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"user_id": user.ID.String()},
			Data: audit.Change("user", "set_password", user.ID, map[string]any{"sessions_revoked": tag.RowsAffected(),
				"database_tokens_revoked": tokens, "terminal_tickets_revoked": tickets, "api_tokens_revoked": apiTokens.RowsAffected(),
				"ssh_keys_removed": sshKeys.RowsAffected()}),
		})
	})
}

// refreshInterval bounds how often a session's idle deadline is written:
// at most once a minute, and always well within the idle timeout, so an
// active session never expires between two refreshes.
func (s *Service) refreshInterval() time.Duration {
	return min(time.Minute, s.cfg.IdleTimeout/4)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// appendLogin records a login event in the system organization and, when
// a directory or an identity provider owns the user, a copy in that
// organization, for its administrators (migration 0028).
func appendLogin(ctx context.Context, tx pgx.Tx, ev audit.Event) error {
	if err := audit.Append(ctx, tx, ev); err != nil {
		return err
	}
	if ev.Actor == nil || ev.Actor.Type != audit.ActorUser {
		return nil
	}
	user, err := uuid.Parse(ev.Actor.ID)
	if err != nil {
		return nil
	}
	var owner *uuid.UUID
	if err := tx.QueryRow(ctx, "SELECT bastionos_user_owner($1)", user).Scan(&owner); err != nil {
		return err
	}
	if owner == nil || *owner == ev.Org {
		return nil
	}
	cp := ev
	cp.Org = *owner
	return audit.Append(ctx, tx, cp)
}

// writeLogin is appendLogin in a transaction of its own.
func (s *Service) writeLogin(ctx context.Context, ev audit.Event) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error { return appendLogin(ctx, tx, ev) })
}

// SetRequireAdminKeys turns the security key requirement of
// administrators on or off after New (tests).
func (s *Service) SetRequireAdminKeys(on bool) { s.cfg.RequireAdminKeys = on }

// SetRequireUserMFA turns the second factor requirement of every user
// (RequireUserMFA) on or off, for tests.
func (s *Service) SetRequireUserMFA(on bool) { s.cfg.RequireUserMFA = on }

// approvalState is the state of sess, whose second-factor state is state:
// MFAApproval while a sign-in rule holds it for a review not approved
// (ADR-0137); the second factor comes first.
func approvalState(state string, sess Session) string {
	if state == MFAComplete && sess.SignInReview != nil && sess.reviewStatus != signin.ReviewApproved {
		return MFAApproval
	}
	return state
}

// ReviewStatus is the status of the review that holds sess, as of its
// lookup: "" when none does.
func (sess Session) ReviewStatus() string { return sess.reviewStatus }

// reasonSignInRule is the audited reason of a sign-in a rule refused.
const reasonSignInRule = "sign_in_rule"

// signInRule decides user's sign-in by the sign-in rules (ADR-0137). A
// deny is audited (login.failed, reason sign_in_rule, with method and
// extra) and returned as ErrInvalidCredentials; a review returns the rule
// that holds the sign-in; an allow returns nil.
func (s *Service) signInRule(ctx context.Context, user iam.User, method string, extra map[string]any, c Client) (*signin.Rule, error) {
	if s.Rules == nil {
		return nil, nil
	}
	ip, err := netip.ParseAddr(c.Address)
	if err != nil {
		ip = netip.Addr{}
	}
	d, err := s.Rules.Decide(ctx, user.ID, c.signInClient(), ip)
	if err != nil {
		return nil, err
	}
	switch d.Action {
	case signin.ActionDeny:
		data := map[string]any{"rule_id": d.Rule.ID.String(), "rule_name": d.Rule.Name, "client": c.signInClient()}
		for k, v := range extra {
			data[k] = v
		}
		return nil, s.Refused(ctx, method, reasonSignInRule, &user, "", data, c)
	case signin.ActionReview:
		return d.Rule, nil
	case signin.ActionNotify:
		h := signin.Held{User: user, Client: c.signInClient(), ClientAddress: c.Address, UserAgent: c.UserAgent, Method: method}
		if err := s.Rules.Notify(ctx, d.Rule, h); err != nil {
			return nil, err
		}
	}
	return nil, nil
}
