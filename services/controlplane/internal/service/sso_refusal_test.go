// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"net/http"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

type refusingSSO struct {
	sso.Service
	reason string
}

func (s refusingSSO) Finish(context.Context, string, string, string, *sso.Relay) (sso.Result, error) {
	return sso.Result{}, &sso.Refusal{Reason: s.reason}
}

// Someone the provider signed in is told why BastionOS does not let them
// in; what went wrong with the exchange itself is not told.
func TestSingleSignOnTellsWhyTheUserIsRefused(t *testing.T) {
	a := newTestAPI(t)
	for reason, code := range map[string]string{
		sso.RefusedUsername:       "SSO_USERNAME_INVALID",
		sso.RefusedUsernameTaken:  "SSO_USERNAME_TAKEN",
		sso.RefusedNotProvisioned: "SSO_NOT_PROVISIONED",
		sso.RefusedNotMember:      "SSO_NOT_PROVISIONED",
		sso.RefusedUserDisabled:   "SSO_USER_DISABLED",
		sso.RefusedNonce:          "SSO_FAILED",
		sso.RefusedUnknownState:   "SSO_FAILED",
	} {
		a.srv.SSO = refusingSSO{reason: reason}
		rec := a.do(nil, http.MethodGet, "/api/v1/auth/sso/callback?state=s&code=c", "", nil)
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != "/login?sso_error="+code {
			t.Errorf("%s: %d %s", reason, rec.Code, got)
		}
	}
}
