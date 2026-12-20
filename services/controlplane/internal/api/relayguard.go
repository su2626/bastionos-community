// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/relaylink"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
)

// Web access through an access relay (ADR-0043). The relay entry marks
// each request that came through a relay with relaylink.EntryHeader, set
// to the relay's ID, after removing any copy the user sent. The marker
// only restricts: a user who sends it himself only shuts himself out.
//
// Through a relay, the console answers the operations an external member
// needs to reach their targets from a browser, and nothing else: signing
// in and out (with a second factor), their session and preferences, their
// targets in the relay's organization and terminal tickets for them, and
// their own connections there. Every other operation is refused
// (RELAY_REFUSED); an operation of another organization is not found.

// relayOperations are the operations open through a relay, by their
// operation ID in lower case (the embedded contract capitalizes them).
var relayOperations = map[string]bool{
	"getsystemhealth":    true,
	"login":              true,
	"logout":             true,
	"listloginproviders": true, // the relay's organization's, opened through relays
	"startsinglesignon":  true,
	"finishsinglesignon": true,
	"getsession":         true,
	"verifysecondfactor": true,
	"getmymfa":           true,
	// An external member without a second factor sets up an
	// authenticator app through the portal (ADR-0043, amended
	// 2026-12-19): they never come in from inside.
	"begintotpenrollment":   true,
	"confirmtotpenrollment": true,
	"getmypreferences":      true,
	"updatemypreferences":   true,
	"listorganizations":     true, // the relay's organization only
	"getmypermissions":      true,
	"listplatforms":         true,
	"listmytargets":         true,
	"listmyaccess":          true, // the web terminal's protocols only
	"createterminalticket":  true,
	"listmyconnections":     true,
}

// relayMarked reports whether the request carries the relay entry's
// marker, whatever its value.
func relayMarked(r *http.Request) ([]string, bool) {
	values, marked := r.Header[http.CanonicalHeaderKey(relaylink.EntryHeader)]
	return values, marked
}

func writeRelayRefused(w http.ResponseWriter) {
	WriteProblem(w, newProblem(http.StatusForbidden, "RELAY_REFUSED", "Not available from outside",
		"Only an external member works through an access relay, and only on their own targets."))
}

// GuardRelay wraps the whole public mux, closed by default: a request that
// came through a relay is served only when the mux routes it to the API
// mounted by Mount, whose validator then applies the closed list
// (relayRequest). Every other handler of the mux is refused to it
// (RELAY_REFUSED): the health and version endpoints, and whatever an
// extension registered, even on a more specific pattern under the API's
// path (SCIM), which the validator never sees. A request from inside goes
// on unchanged.
func GuardRelay(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, marked := relayMarked(r); marked {
			if _, pattern := mux.Handler(r); pattern != apiPattern {
				writeRelayRefused(w)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// apiPattern is the pattern Mount registers the API under.
const apiPattern = BasePath + "/"

// relayScope is the relay a request came through and its organization.
type relayScope struct {
	ID, Org uuid.UUID
}

// relayFrom returns the relay the request came through, if any.
func relayFrom(ctx context.Context) (relayScope, bool) {
	r, ok := ctx.Value(relayKey).(relayScope)
	return r, ok
}

// RelayAuthenticator is what the console needs of the session service for
// requests that came through a relay (auth.Service).
type RelayAuthenticator interface {
	RelayOrg(ctx context.Context, relay uuid.UUID) (uuid.UUID, error)
	RelayCheck(ctx context.Context, user, relay uuid.UUID) (uuid.UUID, string, error)
	AuthenticateRelay(ctx context.Context, cookie string, relay uuid.UUID) (auth.Principal, error)
}

// relayRequest scopes a request that came through a relay: the relay must
// be active, the operation open through a relay, and an organization in
// its path the relay's. It reports whether the request may continue;
// otherwise it has written the problem. A request from inside goes on
// unchanged.
func (s *Server) relayRequest(w http.ResponseWriter, r *http.Request, operation string, params map[string]string) (*http.Request, bool) {
	values, marked := relayMarked(r)
	if !marked {
		return r, true
	}
	refused := func() (*http.Request, bool) {
		writeRelayRefused(w)
		return r, false
	}
	ra, ok := s.Auth.(RelayAuthenticator)
	if !ok || len(values) != 1 || !relayOperations[strings.ToLower(operation)] {
		return refused()
	}
	id, err := uuid.Parse(values[0])
	if err != nil {
		return refused()
	}
	org, err := ra.RelayOrg(r.Context(), id)
	switch {
	case err != nil:
		s.Log.Error("relay lookup failed", "error", err.Error())
		WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
		return r, false
	case org == uuid.Nil:
		return refused()
	}
	if v, ok := params["orgId"]; ok && v != org.String() {
		WriteProblem(w, errNotFound)
		return r, false
	}
	return r.WithContext(context.WithValue(r.Context(), relayKey, relayScope{ID: id, Org: org})), true
}

// relayOrgs keeps, of the organizations ids, the relay's when the request
// came through one.
//
// An API token limited to one organization (ADR-0141) keeps that one too.
func relayOrgs(ctx context.Context, ids []uuid.UUID) []uuid.UUID {
	ids = tokenOrgs(ctx, ids)
	rs, ok := relayFrom(ctx)
	if !ok {
		return ids
	}
	for _, id := range ids {
		if id == rs.Org {
			return []uuid.UUID{id}
		}
	}
	return []uuid.UUID{}
}

// relayPrincipal resolves the session cookie of a request that came
// through relay rs: the session must have been opened through it, and its
// user must still be allowed to work through it (an external member of the
// relay's organization, not frozen). Otherwise the request is not
// authenticated.
func (s *Server) relayPrincipal(ctx context.Context, ra RelayAuthenticator, cookie string, rs relayScope) (auth.Principal, error) {
	p, err := ra.AuthenticateRelay(ctx, cookie, rs.ID)
	if err != nil {
		return p, err
	}
	_, reason, err := ra.RelayCheck(ctx, p.User.ID, rs.ID)
	switch {
	case err != nil:
		return auth.Principal{}, err
	case reason != "":
		s.Log.Info("relay session refused", "user_id", p.User.ID, "relay_id", rs.ID, "reason", reason)
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return p, nil
}
