// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"encoding/json"
	"strings"
	"unicode"
)

// ProtocolWeb is the protocol of a web interface of administration
// (ADR-0125): opened in an isolated browser at the browser service.
const ProtocolWeb = "web"

// Sign-in modes of a web asset.
const (
	WebLoginForm  = "form"  // a sign-in form, filled and submitted
	WebLoginBasic = "basic" // HTTP authentication
	WebLoginNone  = "none"  // nothing filled
)

// WebSettings is how a web asset is opened (ADR-0125).
type WebSettings struct {
	// Scheme is https or http.
	Scheme string `json:"scheme"`
	// Path is the page opened first, from "/".
	Path string `json:"path"`
	// LoginMode is form, basic or none.
	LoginMode string `json:"login_mode"`
	// The CSS selectors of the sign-in form; empty: found by the browser
	// (the visible password field and the text field before it; Enter
	// submits).
	UsernameSelector string `json:"username_selector,omitempty"`
	PasswordSelector string `json:"password_selector,omitempty"`
	SubmitSelector   string `json:"submit_selector,omitempty"`
}

// DefaultWebSettings are those of a web asset created without any.
func DefaultWebSettings() WebSettings {
	return WebSettings{Scheme: "https", Path: "/", LoginMode: WebLoginForm}
}

const (
	maxWebPath     = 1024
	maxWebSelector = 512
)

// normalize validates s and fills its defaults.
func (s WebSettings) normalize() (WebSettings, bool) {
	s.Scheme = strings.ToLower(strings.TrimSpace(s.Scheme))
	if s.Scheme == "" {
		s.Scheme = "https"
	}
	s.Path = strings.TrimSpace(s.Path)
	if s.Path == "" {
		s.Path = "/"
	}
	if s.LoginMode == "" {
		s.LoginMode = WebLoginForm
	}
	s.UsernameSelector = strings.TrimSpace(s.UsernameSelector)
	s.PasswordSelector = strings.TrimSpace(s.PasswordSelector)
	s.SubmitSelector = strings.TrimSpace(s.SubmitSelector)
	switch {
	case s.Scheme != "https" && s.Scheme != "http",
		s.LoginMode != WebLoginForm && s.LoginMode != WebLoginBasic && s.LoginMode != WebLoginNone,
		!validWebPath(s.Path):
		return WebSettings{}, false
	}
	for _, sel := range []string{s.UsernameSelector, s.PasswordSelector, s.SubmitSelector} {
		if len(sel) > maxWebSelector || strings.IndexFunc(sel, unicode.IsControl) >= 0 {
			return WebSettings{}, false
		}
	}
	if s.LoginMode != WebLoginForm {
		s.UsernameSelector, s.PasswordSelector, s.SubmitSelector = "", "", ""
	}
	return s, true
}

// validWebPath accepts an absolute path with its query, without fragment,
// spaces, backslashes or control characters.
func validWebPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > maxWebPath {
		return false
	}
	return strings.IndexFunc(p, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\' || r == '#'
	}) < 0
}

// NormalizeWebSettings validates settings given to the API.
func NormalizeWebSettings(s WebSettings) (WebSettings, bool) { return s.normalize() }

func hasProtocol(ps []Protocol, name string) bool {
	for _, p := range ps {
		if p.Name == name {
			return true
		}
	}
	return false
}

// webColumn is the value of assets.web_settings for an asset offering
// protocols: the settings given, the current ones or the defaults when it
// offers the web protocol, NULL otherwise.
func webColumn(ps []Protocol, given, current *WebSettings) ([]byte, *WebSettings, bool) {
	if !hasProtocol(ps, ProtocolWeb) {
		if given != nil {
			return nil, nil, false // settings for an asset without the web protocol
		}
		return nil, nil, true
	}
	s := DefaultWebSettings()
	switch {
	case given != nil:
		s = *given
	case current != nil:
		s = *current
	}
	s, ok := s.normalize()
	if !ok {
		return nil, nil, false
	}
	b, err := json.Marshal(s)
	return b, &s, err == nil
}

// scanWeb reads assets.web_settings.
func scanWeb(b []byte) *WebSettings {
	if len(b) == 0 {
		return nil
	}
	var s WebSettings
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}
