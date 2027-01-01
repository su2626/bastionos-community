// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// Client is an OpenBao client authenticated with the component's machine
// identity. It keeps its token alive: renewal while possible, a new login
// when the token reaches its maximum TTL or is revoked.
type Client struct {
	cfg       *Config
	component string
	api       *api.Client
	log       *slog.Logger

	mu        sync.RWMutex
	token     *api.Secret
	expiresAt time.Time
	loggedIn  time.Time
	// nodes are the API addresses of the cluster, as last listed
	// (learnNodes).
	nodes []string
	// grace keeps a token just obtained from being dropped (tokenRefused).
	grace time.Duration

	// refused is signalled when OpenBao no longer knows the token (an
	// OpenBao started again from empty storage, a revoked token): Run logs
	// in again at once instead of at the next renewal.
	refused chan struct{}

	// vet, when set, checks a new token before it is used: the preflight
	// check of a service that started while OpenBao was out of reach
	// (Setup). It is cleared once a token passed it.
	vet func(ctx context.Context, l *api.Client) error
}

// ErrNotAuthenticated is returned when no valid token is held.
var ErrNotAuthenticated = errors.New("openbao: not authenticated")

// NewClient builds a client for component. It does not contact OpenBao.
func NewClient(cfg *Config, component string, log *slog.Logger) (*Client, error) {
	if cfg.AuthMethod == "" {
		return nil, errors.New("openbao: BASTION_OPENBAO_AUTH_METHOD is not set")
	}
	if !slices.Contains(Components, component) {
		return nil, fmt.Errorf("openbao: unknown component %q", component)
	}
	hc, err := cfg.HTTPClient(30 * time.Second)
	if err != nil {
		return nil, err
	}
	ac := api.NewConfig()
	ac.Address = cfg.Addr
	ac.HttpClient = hc
	ac.Timeout = 30 * time.Second
	ac.MaxRetries = 0 // retries are handled by Run, with backoff
	if ac.Error != nil {
		return nil, ac.Error
	}
	c, err := api.NewClient(ac)
	if err != nil {
		return nil, fmt.Errorf("openbao: %w", err)
	}
	c.SetCheckRedirect(hc.CheckRedirect)
	c.ClearToken()
	if cfg.Namespace != "" {
		c.SetNamespace(cfg.Namespace)
	}
	return &Client{cfg: cfg, component: component, api: c, log: log, refused: make(chan struct{}, 1), grace: 30 * time.Second}, nil
}

// API returns the underlying OpenBao client. Callers must not change its
// token or namespace.
func (c *Client) API() *api.Client { return c.api }

// KV returns the KV v2 engine at the configured mount (BASTION_OPENBAO_KV_MOUNT).
func (c *Client) KV() *api.KVv2 { return c.api.KVv2(c.cfg.KVMount) }

// TransitMount returns the configured Transit mount (BASTION_OPENBAO_TRANSIT_MOUNT).
func (c *Client) TransitMount() string { return c.cfg.TransitMount }

// errCredentials marks a machine identity that cannot be read locally.
var errCredentials = errors.New("openbao: machine identity unreadable")

func readFile(path, what string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator configuration
	if err != nil {
		return "", fmt.Errorf("%w: cannot read %s file", errCredentials, what)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%w: %s file is empty", errCredentials, what)
	}
	return v, nil
}

// Login authenticates with the configured machine identity and stores the
// token. Credentials are read from their files at each call.
func (c *Client) Login(ctx context.Context) error {
	body := map[string]any{}
	switch c.cfg.AuthMethod {
	case "kubernetes", "jwt":
		jwt, err := readFile(c.cfg.JWTFile, "JWT")
		if err != nil {
			return err
		}
		body["role"], body["jwt"] = c.cfg.AuthRole, jwt
	case "approle":
		roleID, err := readFile(c.cfg.RoleIDFile, "AppRole role_id")
		if err != nil {
			return err
		}
		secretID, err := readFile(c.cfg.SecretIDFile, "AppRole secret_id")
		if err != nil {
			return err
		}
		body["role_id"], body["secret_id"] = roleID, secretID
	case "cert":
		body["name"] = c.cfg.AuthRole
	}
	// Login requests are made without a token.
	lc, err := c.api.CloneWithHeaders()
	if err != nil {
		return err
	}
	lc.ClearToken()
	sec, err := lc.Logical().WriteWithContext(ctx, "auth/"+c.cfg.AuthMount+"/login", body)
	if err != nil {
		return fmt.Errorf("openbao login (%s at auth/%s): %w", c.cfg.AuthMethod, c.cfg.AuthMount, scrub(err))
	}
	if sec == nil || sec.Auth == nil || sec.Auth.ClientToken == "" {
		return errors.New("openbao login: no token in response")
	}
	c.mu.RLock()
	vet := c.vet
	c.mu.RUnlock()
	if vet != nil {
		// The token is checked on its own client and is never used, by
		// this service, before it passed.
		vc, err := c.api.CloneWithHeaders()
		if err != nil {
			return err
		}
		vc.SetToken(sec.Auth.ClientToken)
		if err := vet(ctx, vc); err != nil {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			_ = vc.Auth().Token().RevokeSelfWithContext(rctx, "")
			cancel()
			return err
		}
	}
	c.mu.Lock()
	c.vet = nil
	c.token = sec
	c.loggedIn = time.Now()
	c.expiresAt = c.loggedIn.Add(time.Duration(sec.Auth.LeaseDuration) * time.Second)
	c.api.SetToken(sec.Auth.ClientToken)
	c.mu.Unlock()
	select { // a refusal of the previous token
	case <-c.refused:
	default:
	}
	c.log.Info("openbao login succeeded", "method", c.cfg.AuthMethod, "role", c.cfg.AuthRole,
		"ttl", (time.Duration(sec.Auth.LeaseDuration) * time.Second).String(), "policies", sec.Auth.Policies)
	return nil
}

// scrub replaces API errors with the HTTP status and a fixed description.
// The server's error text is dropped: an auth backend or a proxy may echo
// the submitted JWT, secret ID or token in it, and these errors are logged
// and printed by `openbao check`.
func scrub(err error) error {
	var re *api.ResponseError
	if errors.As(err, &re) {
		return &StatusError{Code: re.StatusCode}
	}
	return err
}

// StatusError is an answer of OpenBao with an error status, without the
// server's text (scrub).
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	desc := http.StatusText(e.Code)
	if desc == "" {
		desc = "unexpected status"
	}
	return fmt.Sprintf("HTTP %d: %s", e.Code, desc)
}

// Unreachable reports whether err means that OpenBao could not serve the
// request at all: no answer (network, DNS, timeout), sealed or standby
// without an active node (5xx), or rate limited. An answer that refuses the
// request (4xx), an unreadable machine identity or a failed preflight
// check are not: waiting would not change them.
func Unreachable(err error) bool {
	if err == nil || errors.Is(err, errCredentials) {
		return false
	}
	var pe *PreflightError
	if errors.As(err, &pe) {
		return false
	}
	var se *StatusError
	var re *api.ResponseError
	switch {
	case errors.As(err, &se):
		return se.Code >= 500 || se.Code == http.StatusTooManyRequests
	case errors.As(err, &re):
		return re.StatusCode >= 500 || re.StatusCode == http.StatusTooManyRequests
	}
	return true
}

// PreflightError is the refusal of a token by the preflight check: a
// capability is missing or the token is root (ADR-0007).
type PreflightError struct{ Report Report }

func (e *PreflightError) Error() string {
	return "openbao preflight failed for " + e.Report.Component + ": " + strings.Join(e.Report.Problems, "; ")
}

// Authenticated reports whether a token is held and not expired.
func (c *Client) Authenticated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token != nil && (c.expiresAt.IsZero() || time.Now().Before(c.expiresAt) || c.token.Auth.LeaseDuration == 0)
}

// stale reports whether less than a tenth of the token's lifetime is left:
// a renewal could come too late. A token just obtained or renewed never is.
// c.mu is held.
func (c *Client) stale() bool {
	if c.token == nil || c.token.Auth == nil || c.token.Auth.LeaseDuration == 0 || c.expiresAt.IsZero() {
		return false
	}
	return time.Until(c.expiresAt) < time.Duration(c.token.Auth.LeaseDuration)*time.Second/10
}

// LoginWithRetry logs in, retrying with exponential backoff until it
// succeeds or timeout elapses. A failed preflight check (PreflightError)
// is returned at once.
func (c *Client) LoginWithRetry(ctx context.Context, timeout time.Duration) error {
	return c.loginWithRetry(ctx, timeout, 0)
}

// loginWithRetry is LoginWithRetry that also gives up once OpenBao has
// been out of reach (Unreachable) for unreachableFor, when it is not 0.
func (c *Client) loginWithRetry(ctx context.Context, timeout, unreachableFor time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	delay := 500 * time.Millisecond
	var since time.Time // start of the current run of Unreachable errors
	for {
		attempt := time.Now()
		actx, acancel := ctx, context.CancelFunc(func() {})
		if unreachableFor > 0 {
			// An OpenBao that accepts connections but does not answer
			// (paused, overloaded) costs no more than the window.
			actx, acancel = context.WithTimeout(ctx, unreachableFor)
		}
		err := c.Login(actx)
		acancel()
		if err == nil {
			return nil
		}
		var pe *PreflightError
		if errors.As(err, &pe) {
			return err
		}
		if !Unreachable(err) {
			since = time.Time{}
		} else if since.IsZero() {
			since = attempt
		}
		if unreachableFor > 0 && !since.IsZero() && time.Since(since) >= unreachableFor {
			return fmt.Errorf("openbao out of reach for %s: %w", unreachableFor, err)
		}
		c.log.Warn("openbao login failed, retrying", "error", err.Error(), "in", delay.String())
		select {
		case <-ctx.Done():
			return fmt.Errorf("openbao login did not succeed within %s: %w", timeout, err)
		case <-time.After(delay):
		}
		delay = min(delay*2, 15*time.Second)
	}
}

// Run keeps the token valid until ctx ends, then revokes it. It renews the
// token while it is renewable and logs in again when renewal stops (max TTL
// reached, token revoked, OpenBao restarted). It returns early when a new
// token fails the preflight check (PreflightError), after calling
// onRefused when set.
func (c *Client) Run(ctx context.Context) { c.run(ctx, nil) }

func (c *Client) run(ctx context.Context, onRefused func(error)) {
	defer c.revoke()
	for ctx.Err() == nil {
		c.mu.RLock()
		tok, stale := c.token, c.stale()
		c.mu.RUnlock()
		if tok != nil && stale {
			// Obtained at start, then not renewed while the instance waited
			// on standby (ADR-0143). The watcher would count a whole new
			// lifetime from now before it gave the dead token up.
			c.log.Info("openbao token expired while this instance waited, logging in again")
			c.clearToken()
			tok = nil
		}
		if tok == nil {
			var pe *PreflightError
			if err := c.LoginWithRetry(ctx, time.Minute); errors.As(err, &pe) {
				if onRefused != nil {
					onRefused(err)
				}
				return
			}
			continue
		}
		w, err := c.api.NewLifetimeWatcher(&api.LifetimeWatcherInput{Secret: tok})
		if err != nil {
			c.log.Error("openbao token watcher", "error", err.Error())
			c.clearToken()
			continue
		}
		go w.Start()
		c.watch(ctx, w)
		w.Stop()
	}
}

func (c *Client) watch(ctx context.Context, w *api.LifetimeWatcher) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.refused:
			c.log.Warn("openbao no longer accepts the token (expired, revoked or OpenBao reset), logging in again")
			c.clearToken()
			return
		case err := <-w.DoneCh():
			if err != nil {
				c.log.Warn("openbao token renewal stopped, logging in again", "error", scrub(err).Error())
			} else {
				c.log.Info("openbao token reached its maximum TTL, logging in again")
			}
			c.clearToken()
			return
		case r := <-w.RenewCh():
			if r != nil && r.Secret != nil && r.Secret.Auth != nil {
				c.mu.Lock()
				c.expiresAt = r.RenewedAt.Add(time.Duration(r.Secret.Auth.LeaseDuration) * time.Second)
				c.mu.Unlock()
			}
		}
	}
}

func (c *Client) clearToken() {
	c.mu.Lock()
	c.token = nil
	c.api.ClearToken()
	c.mu.Unlock()
}

func (c *Client) revoke() {
	if !c.Authenticated() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.api.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		c.log.Warn("openbao token revocation failed", "error", scrub(err).Error())
	}
	c.clearToken()
}

// HealthCheck is a readiness check: OpenBao is reachable with a valid
// token for this component.
func (c *Client) HealthCheck(ctx context.Context) error {
	if !c.Authenticated() {
		c.expired()
		return ErrNotAuthenticated
	}
	if _, err := c.api.Auth().Token().LookupSelfWithContext(ctx); err != nil {
		c.tokenRefused(err)
		return fmt.Errorf("token lookup: %w", scrub(err))
	}
	return nil
}

// tokenRefused tells Run to log in again when OpenBao answers 403 to the
// client's own token, which it may always look up (policies and
// requirements.go). A token just obtained is kept, so that a policy
// without lookup-self cannot turn this into a login loop.
func (c *Client) tokenRefused(err error) {
	var re *api.ResponseError
	if !errors.As(err, &re) || re.StatusCode != http.StatusForbidden {
		return
	}
	c.mu.RLock()
	young := time.Since(c.loggedIn) < c.grace
	c.mu.RUnlock()
	if !young {
		c.loginAgain()
	}
}

// expired tells Run to log in again when the token it holds is past its
// lifetime: renewals failed, or the machine was suspended.
func (c *Client) expired() {
	c.mu.RLock()
	held := c.token != nil
	c.mu.RUnlock()
	if held {
		c.loginAgain()
	}
}

func (c *Client) loginAgain() {
	if c.refused == nil {
		return
	}
	select {
	case c.refused <- struct{}{}:
	default:
	}
}
