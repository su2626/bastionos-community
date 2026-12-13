// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package browser

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/services/web-browser/internal/cdp"
)

// Sign-in (ADR-0125). The browser signs the user in with the account's
// credential, which the user never sees:
//
//   - form: when a page of the asset's origin shows a visible password
//     field, the username (the field before it, or the one the asset's
//     selector names) and the password are typed into the page with
//     Input.insertText, as a keyboard would, then the form is submitted
//     (Enter, or a click on the submit selector);
//   - basic: HTTP authentication challenges of the asset's origin are
//     answered with the credential;
//   - none: nothing is filled.
//
// The credential goes to the asset's origin only, at most maxFills times
// a session; a password still in a field a few seconds after a fill
// (a refused sign-in) is cleared.
const (
	maxFills     = 3
	pollInterval = 700 * time.Millisecond
	fillCooldown = 4 * time.Second
	clearAfter   = 6 * time.Second
)

// Login is how the browser signs in.
type Login struct {
	Mode             string `json:"mode"` // form, basic or none
	Username         string `json:"username,omitempty"`
	Password         string `json:"password,omitempty"`
	UsernameSelector string `json:"username_selector,omitempty"`
	PasswordSelector string `json:"password_selector,omitempty"`
	SubmitSelector   string `json:"submit_selector,omitempty"`
}

// selectors is what the page scripts are given, JSON-encoded.
type selectors struct {
	U string `json:"u"`
	P string `json:"p"`
	S string `json:"s"`
}

const scriptPrelude = `const sel = %SEL%;
const vis = e => { if (!e || e.disabled || e.readOnly) return false; const r = e.getBoundingClientRect(); const st = getComputedStyle(e); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'; };
const q = s => { try { return s ? document.querySelector(s) : null; } catch (e) { return null; } };
const pwd = () => sel.p ? q(sel.p) : [...document.querySelectorAll('input[type=password]')].find(vis);
const usr = p => { if (sel.u) return q(sel.u); const all = [...document.querySelectorAll('input')].filter(vis); for (let j = all.indexOf(p) - 1; j >= 0; j--) { const t = (all[j].getAttribute('type') || 'text').toLowerCase(); if (t === 'text' || t === 'email' || t === 'tel') return all[j]; } return null; };
`

// script builds an expression from body with the selectors.
func script(sel selectors, body string) string {
	b, _ := json.Marshal(sel)
	return "(() => {" + strings.Replace(scriptPrelude, "%SEL%", string(b), 1) + body + "})()"
}

const (
	bodyDetect   = `const p = pwd(); return {origin: location.origin, found: vis(p)};`
	bodyUser     = `const p = pwd(); const u = usr(p); if (!vis(u)) return false; u.focus(); if (u.select) u.select(); return document.activeElement === u;`
	bodyPassword = /* #nosec G101 -- a script, no credential */ `const p = pwd(); if (!vis(p)) return false; p.focus(); p.select(); return document.activeElement === p;`
	bodySubmit   = `const b = q(sel.s); if (!b) return false; b.click(); return true;`
	bodyClear    = `let n = 0; const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; for (const e of document.querySelectorAll('input[type=password]')) { if (e.value) { set.call(e, ''); e.dispatchEvent(new Event('input', {bubbles: true})); n++; } } return n;`
)

// signer signs one browser in.
type signer struct {
	c      *cdp.Conn
	login  Login
	origin string
	sel    selectors
	log    *slog.Logger

	mu       sync.Mutex
	start    string
	opened   bool            // the first page was sent to start
	pages    map[string]bool // page sessions
	fills    int
	last     time.Time
	basic    int
	onFilled func()
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// sameOrigin compares an origin a page reports with the asset's, the
// default port written or not.
func sameOrigin(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(s)
		s = strings.TrimSuffix(strings.TrimSuffix(s, ":443"), "/")
		if strings.HasPrefix(s, "http://") {
			s = strings.TrimSuffix(s, ":80")
		}
		return s
	}
	return a != "" && norm(a) == norm(b)
}

func newSigner(c *cdp.Conn, start string, l Login, log *slog.Logger) *signer {
	return &signer{c: c, login: l, start: start, origin: originOf(start), log: log, pages: map[string]bool{},
		sel: selectors{U: l.UsernameSelector, P: l.PasswordSelector, S: l.SubmitSelector}}
}

// run follows the browser's pages until ctx ends.
func (s *signer) run(ctx context.Context) {
	if err := s.c.Call(ctx, "", "Target.setDiscoverTargets", map[string]any{"discover": true}, nil); err != nil {
		s.log.Warn("browser pages not followed", "error", err.Error())
		return
	}
	go s.events(ctx)
	if s.login.Mode != "form" {
		<-ctx.Done()
		return
	}
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.poll(ctx)
		}
	}
}

func (s *signer) events(ctx context.Context) {
	for ev := range s.c.Events {
		switch ev.Method {
		case "Target.targetCreated":
			var p struct {
				TargetInfo struct {
					TargetID string `json:"targetId"`
					Type     string `json:"type"`
				} `json:"targetInfo"`
			}
			if json.Unmarshal(ev.Params, &p) == nil && p.TargetInfo.Type == "page" {
				go s.attach(ctx, p.TargetInfo.TargetID)
			}
		case "Target.detachedFromTarget":
			var p struct {
				SessionID string `json:"sessionId"`
			}
			if json.Unmarshal(ev.Params, &p) == nil {
				s.mu.Lock()
				delete(s.pages, p.SessionID)
				s.mu.Unlock()
			}
		case "Fetch.requestPaused":
			var p struct {
				RequestID string `json:"requestId"`
			}
			if json.Unmarshal(ev.Params, &p) == nil {
				go func(session string) {
					_ = s.c.Call(ctx, session, "Fetch.continueRequest", map[string]any{"requestId": p.RequestID}, nil)
				}(ev.SessionID)
			}
		case "Fetch.authRequired":
			go s.authRequired(ctx, ev)
		}
	}
}

func (s *signer) attach(ctx context.Context, target string) {
	var r struct {
		SessionID string `json:"sessionId"`
	}
	if err := s.c.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": target, "flatten": true}, &r); err != nil {
		s.log.Debug("web sign-in: page not followed", "error", err.Error())
		return
	}
	if s.login.Mode == "basic" {
		// Every request of the page waits for Fetch.continueRequest: the
		// browser asks for its credential through Fetch.authRequired.
		_ = s.c.Call(ctx, r.SessionID, "Fetch.enable", map[string]any{
			"handleAuthRequests": true,
			"patterns":           []map[string]any{{"urlPattern": "*"}},
		}, nil)
	}
	s.mu.Lock()
	s.pages[r.SessionID] = true
	first := !s.opened
	s.opened = true
	s.mu.Unlock()
	// The browser starts on a blank page: the asset's is opened once the
	// page is followed, so that its first request is seen too.
	if first {
		if err := s.c.Call(ctx, r.SessionID, "Page.navigate", map[string]any{"url": s.start}, nil); err != nil {
			s.log.Warn("web session: the asset's page was not opened", "error", err.Error())
		}
	}
}

// authRequired answers an HTTP authentication challenge: with the
// credential for the asset's origin (basic mode, a server's challenge, at
// most maxFills times), refused otherwise.
func (s *signer) authRequired(ctx context.Context, ev cdp.Event) {
	var p struct {
		RequestID string `json:"requestId"`
		Request   struct {
			URL string `json:"url"`
		} `json:"request"`
		AuthChallenge struct {
			Source string `json:"source"`
		} `json:"authChallenge"`
	}
	if json.Unmarshal(ev.Params, &p) != nil {
		return
	}
	resp := map[string]any{"response": "CancelAuth"}
	s.mu.Lock()
	if s.login.Mode == "basic" && p.AuthChallenge.Source == "Server" && sameOrigin(originOf(p.Request.URL), s.origin) && s.basic < maxFills {
		s.basic++
		resp = map[string]any{"response": "ProvideCredentials", "username": s.login.Username, "password": s.login.Password}
	}
	s.mu.Unlock()
	if resp["response"] == "ProvideCredentials" {
		s.log.Info("web sign-in: HTTP authentication answered")
		s.filled()
	}
	_ = s.c.Call(ctx, ev.SessionID, "Fetch.continueWithAuth", map[string]any{"requestId": p.RequestID, "authChallengeResponse": resp}, nil)
}

func (s *signer) filled() {
	if s.onFilled != nil {
		s.onFilled()
	}
}

func (s *signer) eval(ctx context.Context, session, body string, out any) error {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := s.c.Call(cctx, session, "Runtime.evaluate", map[string]any{
		"expression": script(s.sel, body), "returnByValue": true, "userGesture": true,
	}, &r); err != nil {
		return err
	}
	if len(r.ExceptionDetails) > 0 || len(r.Result.Value) == 0 {
		return errScript
	}
	return json.Unmarshal(r.Result.Value, out)
}

type scriptError struct{}

func (scriptError) Error() string { return "page script failed" }

var errScript error = scriptError{}

func (s *signer) poll(ctx context.Context) {
	s.mu.Lock()
	if s.fills >= maxFills || time.Since(s.last) < fillCooldown {
		s.mu.Unlock()
		return
	}
	pages := make([]string, 0, len(s.pages))
	for p := range s.pages {
		pages = append(pages, p)
	}
	s.mu.Unlock()
	for _, page := range pages {
		var d struct {
			Origin string `json:"origin"`
			Found  bool   `json:"found"`
		}
		err := s.eval(ctx, page, bodyDetect, &d)
		s.log.Debug("web sign-in: page checked", "origin", d.Origin, "found", d.Found, "error", err)
		if err != nil || !d.Found || !sameOrigin(d.Origin, s.origin) {
			continue
		}
		s.fill(ctx, page)
		return
	}
}

// fill types the credential into the sign-in form of page.
func (s *signer) fill(ctx context.Context, page string) {
	s.mu.Lock()
	s.fills++
	s.last = time.Now()
	n := s.fills
	s.mu.Unlock()
	insert := func(text string) error {
		return s.c.Call(ctx, page, "Input.insertText", map[string]any{"text": text}, nil)
	}
	var ok bool
	if s.login.Username != "" && s.eval(ctx, page, bodyUser, &ok) == nil && ok {
		if insert(s.login.Username) != nil {
			return
		}
	}
	if s.eval(ctx, page, bodyPassword, &ok) != nil || !ok || insert(s.login.Password) != nil {
		s.log.Warn("web sign-in: the password field could not be filled", "attempt", n)
		return
	}
	submitted := false
	if s.sel.S != "" {
		submitted = s.eval(ctx, page, bodySubmit, &ok) == nil && ok
	}
	if !submitted {
		for _, typ := range []string{"rawKeyDown", "char", "keyUp"} {
			p := map[string]any{"type": typ, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13}
			if typ == "char" {
				p["text"] = "\r"
			}
			_ = s.c.Call(ctx, page, "Input.dispatchKeyEvent", p, nil)
		}
	}
	s.log.Info("web sign-in: form filled and submitted", "attempt", n)
	s.filled()
	// A refused sign-in leaves the password in its field: clear it.
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(clearAfter):
		}
		var cleared int
		if s.eval(ctx, page, bodyClear, &cleared) == nil && cleared > 0 {
			s.log.Info("web sign-in: password left in the page cleared", "fields", cleared)
		}
	}()
}
