// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/directory"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

// ssoOn stands for an installation with single sign-on; refusal is what the
// provider answers about its users.
type ssoOn struct {
	sso.Service
	refusal *error
}

func (s ssoOn) Check(context.Context, uuid.UUID) error { return *s.refusal }

// The SSH key of a user of an identity provider opens only while the
// provider is active and signed them in lately (ADR-0161).
func TestSSHKeyOfASingleSignOnUser(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.auth.SetRequireUserMFA(false)
	var refusal error
	var providers sso.Service = ssoOn{refusal: &refusal}
	a.auth.Present = KeyHolderPresent(directory.New(a.db), a.srv.SSHKeys, func() sso.Service { return providers }, nil)
	bob := a.user(acme.ID, "bob", "")
	sam, err := a.iam.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "sam", DisplayName: "Sam"})
	if err != nil {
		t.Fatal(err)
	}
	provider := uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO identity_providers (id, org_id, name, issuer, client_id) VALUES ($1, $2, 'corp', 'https://idp.example.com', 'x')`, provider, acme.ID)
	exec(`INSERT INTO sso_identities (org_id, provider_id, subject, user_id) VALUES ($1, $2, 'sam', $3)`, acme.ID, provider, sam.ID)

	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), SSHKeys: a.srv.SSHKeys, Users: a.iam,
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	key, text := sshPublicKey(t)
	for _, u := range []iam.User{bob, sam} {
		if _, err := a.srv.SSHKeys.Add(ctx, u, "k", text, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	signIn := func(name string, status int, code string) {
		t.Helper()
		expect(t, gw.post("/ssh-key/login", gatewayapi.SSHKeyRequest{Username: name, PublicKey: key.Marshal(), ClientAddress: "192.0.2.10"}), status, code)
	}
	last := func(ago time.Duration) {
		t.Helper()
		exec(`UPDATE sso_identities SET last_login_at = $1 WHERE user_id = $2`, time.Now().Add(-ago), sam.ID)
	}

	signIn("bob", http.StatusOK, "") // not a user of the provider
	signIn("sam", http.StatusForbidden, "SSO_REQUIRED")
	last(6 * 24 * time.Hour)
	signIn("sam", http.StatusOK, "")
	// The provider, asked, no longer accepts them.
	refusal = &sso.Refusal{Reason: sso.RefusedUserDisabled}
	signIn("sam", http.StatusUnauthorized, "INVALID_CREDENTIALS")
	refusal = nil
	signIn("sam", http.StatusOK, "")
	last(8 * 24 * time.Hour)
	signIn("sam", http.StatusForbidden, "SSO_REQUIRED")
	last(time.Hour)
	exec(`UPDATE identity_providers SET status = 'disabled' WHERE id = $1`, provider)
	signIn("sam", http.StatusUnauthorized, "INVALID_CREDENTIALS")
	// Without single sign-on in the build, the provider says nothing.
	providers = nil
	signIn("sam", http.StatusOK, "")
}
