// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestDeleteAssetsAndAccounts(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	user, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	v := newMemVault()
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	newAsset := func(name string) (Asset, Account) {
		t.Helper()
		a, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: name, Address: "10.0.0.1", Platform: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		c, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetSecret(ctx, v, acme.ID, c.ID, Secret{Password: "pw"}); err != nil {
			t.Fatal(err)
		}
		return a, c
	}

	// A mistyped asset, never used: it goes with its accounts and secrets.
	typo, typoRoot := newAsset("wbe-01")
	if _, err := s.CreateAccount(ctx, acme.ID, typo.ID, AccountCreate{Username: "deploy", CredentialType: CredentialSSHKey}); err != nil {
		t.Fatal(err)
	}
	session := uuid.New()
	exec(`INSERT INTO sessions (id, user_id, token_hash, csrf_token, idle_expires_at, expires_at)
		VALUES ($1, $2, $3, $4, now() + interval '1 hour', now() + interval '1 hour')`,
		session, user.ID, make([]byte, 32), strings.Repeat("c", 32))
	exec(`INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, client_address, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, '', now(), now() + interval '30 seconds')`,
		make([]byte, 32), acme.ID, session, user.ID, typoRoot.ID)
	if err := s.DeleteAsset(ctx, v, beta.ID, typo.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("other organization: %v", err)
	}
	if err := s.DeleteAsset(ctx, nil, acme.ID, typo.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("secret without a vault: %v", err)
	}
	if err := s.DeleteAsset(ctx, v, acme.ID, typo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAsset(ctx, acme.ID, typo.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("asset still there: %v", err)
	}
	if _, err := s.GetAccount(ctx, acme.ID, typoRoot.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("account still there: %v", err)
	}
	if live := v.live(SecretPath(acme.ID, typoRoot.ID)); len(live) != 0 {
		t.Errorf("secret kept: %v", live)
	}
	if err := s.DeleteAsset(ctx, v, acme.ID, typo.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("deleted twice: %v", err)
	}
	recs, _, err := audit.List(ctx, db, acme.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var recorded int
	for _, r := range recs {
		raw := string(r.Envelope)
		if strings.Contains(raw, `"action":"delete"`) && strings.Contains(raw, `"wbe-01"`) {
			recorded++
		}
	}
	if recorded != 1 {
		t.Errorf("%d audit events for the delete", recorded)
	}

	// An asset with a connection keeps its history: it can only be
	// disabled, and so can its accounts.
	web, webRoot := newAsset("web-01")
	exec(`INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', $6)`, uuid.New(), acme.ID, user.ID, web.ID, webRoot.ID, time.Now().Add(time.Minute))
	if err := s.DeleteAsset(ctx, v, acme.ID, web.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("asset with a connection: %v", err)
	}
	if err := s.DeleteAccount(ctx, v, acme.ID, webRoot.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("account with a connection: %v", err)
	}
	if live := v.live(SecretPath(acme.ID, webRoot.ID)); len(live) != 1 {
		t.Errorf("secret of a kept account: %v", live)
	}
	// A new account on it was never used: it can go.
	spare, err := s.CreateAccount(ctx, acme.ID, web.ID, AccountCreate{Username: "spare", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAccount(ctx, nil, acme.ID, spare.ID); err != nil {
		t.Errorf("account without a secret and no vault: %v", err)
	}

	// An asset or account an access policy names cannot go either.
	db1, db1Root := newAsset("db-01")
	policy := uuid.New()
	exec(`INSERT INTO access_policies (id, org_id, name, effect) VALUES ($1, $2, 'dba', 'allow')`, policy, acme.ID)
	exec(`INSERT INTO access_policy_targets (org_id, policy_id, account_id) VALUES ($1, $2, $3)`, acme.ID, policy, db1Root.ID)
	if err := s.DeleteAsset(ctx, v, acme.ID, db1.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("asset whose account a policy names: %v", err)
	}
	if err := s.DeleteAccount(ctx, v, acme.ID, db1Root.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("account a policy names: %v", err)
	}
	exec(`DELETE FROM access_policies WHERE org_id = $1 AND id = $2`, acme.ID, policy)
	v.fail = true
	if err := s.DeleteAccount(ctx, v, acme.ID, db1Root.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("vault down: %v", err)
	}
	v.fail = false
	if _, err := s.GetAccount(ctx, acme.ID, db1Root.ID); err != nil {
		t.Errorf("account lost while the vault was down: %v", err)
	}
	if err := s.DeleteAccount(ctx, v, acme.ID, db1Root.ID); err != nil {
		t.Fatal(err)
	}
	if live := v.live(SecretPath(acme.ID, db1Root.ID)); len(live) != 0 {
		t.Errorf("secret kept: %v", live)
	}
	// The vault failing after a first secret is destroyed: the asset stays,
	// the first account recorded without a secret, the second still with
	// its own; the delete then goes through.
	two, twoRoot := newAsset("two-01")
	twoOps, err := s.CreateAccount(ctx, acme.ID, two.ID, AccountCreate{Username: "ops", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, twoOps.ID, Secret{Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	first, second := twoRoot, twoOps
	if second.ID.String() < first.ID.String() {
		first, second = second, first
	}
	flaky := &flakyVault{memVault: v, left: 1}
	if err := s.DeleteAsset(ctx, flaky, acme.ID, two.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("vault failing midway: %v", err)
	}
	if _, err := s.GetAsset(ctx, acme.ID, two.ID); err != nil {
		t.Errorf("asset lost while the vault failed: %v", err)
	}
	if a, err := s.GetAccount(ctx, acme.ID, first.ID); err != nil || a.HasSecret || len(v.live(SecretPath(acme.ID, first.ID))) != 0 {
		t.Errorf("first account: %+v %v, live %v", a, err, v.live(SecretPath(acme.ID, first.ID)))
	}
	if a, err := s.GetAccount(ctx, acme.ID, second.ID); err != nil || !a.HasSecret || len(v.live(SecretPath(acme.ID, second.ID))) != 1 {
		t.Errorf("second account: %+v %v", a, err)
	}
	if err := s.DeleteAsset(ctx, v, acme.ID, two.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccount(ctx, acme.ID, second.ID); !errors.Is(err, iam.ErrNotFound) || len(v.live(SecretPath(acme.ID, second.ID))) != 0 {
		t.Errorf("second account after the retry: %v", err)
	}
}

// flakyVault destroys left secrets, then fails.
type flakyVault struct {
	*memVault
	left int
}

func (f *flakyVault) DestroyAll(ctx context.Context, path string) error {
	if f.left == 0 {
		return errVault
	}
	f.left--
	return f.memVault.DestroyAll(ctx, path)
}
