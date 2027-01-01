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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// deleteAsset disables an asset, asks for its deletion unless it is asked
// for already, and approves it.
func deleteAsset(t *testing.T, db *store.DB, s *Store, ctx context.Context, v Vault, org, id uuid.UUID, erase bool) error {
	t.Helper()
	users, _, err := iam.New(db).ListUsers(t.Context(), iam.Page{}, "", "remover")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) == 0 {
		u, err := iam.New(db).CreateUser(t.Context(), iam.UserCreate{Username: "remover", DisplayName: "Remover"})
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	by := users[0].ID
	disabled := iam.StatusDisabled
	if _, err := s.UpdateAsset(t.Context(), org, id, AssetUpdate{Status: &disabled}); err != nil {
		return err
	}
	r, err := s.RequestDeletion(t.Context(), org, id, by, "no longer used", erase)
	if errors.Is(err, ErrDeletionRequested) {
		pending, err := s.PendingDeletions(t.Context(), org, by, []uuid.UUID{id})
		if err != nil {
			t.Fatal(err)
		}
		r = pending[id]
	} else if err != nil {
		return err
	}
	_, err = s.ApproveDeletion(ctx, v, org, r.ID, by, "", true)
	return err
}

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
	if err := deleteAsset(t, db, s, ctx, v, beta.ID, typo.ID, false); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("other organization: %v", err)
	}
	if err := deleteAsset(t, db, s, ctx, nil, acme.ID, typo.ID, false); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("secret without a vault: %v", err)
	}
	if err := deleteAsset(t, db, s, ctx, v, acme.ID, typo.ID, false); err != nil {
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
	if err := deleteAsset(t, db, s, ctx, v, acme.ID, typo.ID, false); !errors.Is(err, iam.ErrNotFound) {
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

	// An asset with an open connection stays; an account that served can
	// only be disabled.
	web, webRoot := newAsset("web-01")
	exec(`INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', $6)`, uuid.New(), acme.ID, user.ID, web.ID, webRoot.ID, time.Now().Add(time.Minute))
	if err := deleteAsset(t, db, s, ctx, v, acme.ID, web.ID, false); !errors.Is(err, ErrOpenSessions) {
		t.Errorf("asset with an open connection: %v", err)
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

	// An account an access policy names cannot go either.
	_, db1Root := newAsset("db-01")
	policy := uuid.New()
	exec(`INSERT INTO access_policies (id, org_id, name, effect) VALUES ($1, $2, 'dba', 'allow')`, policy, acme.ID)
	exec(`INSERT INTO access_policy_targets (org_id, policy_id, account_id) VALUES ($1, $2, $3)`, acme.ID, policy, db1Root.ID)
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
	if err := deleteAsset(t, db, s, ctx, flaky, acme.ID, two.ID, false); !errors.Is(err, ErrVaultUnavailable) {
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
	if err := deleteAsset(t, db, s, ctx, v, acme.ID, two.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccount(ctx, acme.ID, second.ID); !errors.Is(err, iam.ErrNotFound) || len(v.live(SecretPath(acme.ID, second.ID))) != 0 {
		t.Errorf("second account after the retry: %v", err)
	}
}

// TestDeleteUsedAsset covers ADR-0164: an asset that served and that
// policies name goes, its history stays under its name, the policies that
// name nothing else go with it, and its name and license place are free.
func TestDeleteUsedAsset(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	user, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	inOrg := func(f func(tx pgx.Tx) error) {
		t.Helper()
		if err := db.InOrg(ctx, acme.ID, f); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		inOrg(func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		inOrg(func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) })
		return n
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
		return a, c
	}
	old, oldRoot := newAsset("old-01")
	other, otherRoot := newAsset("other-01")
	jump, jumpRoot := newAsset("jump-01")

	// A finished session to it, and one that goes through it.
	conn, through := uuid.New(), uuid.New()
	exec(`INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', now())`, conn, acme.ID, user.ID, old.ID, oldRoot.ID)
	exec(`INSERT INTO connections (id, org_id, user_id, asset_id, account_id, jump_account_id, protocol, gateway, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'ssh', 'gw-1', now())`, through, acme.ID, user.ID, other.ID, otherRoot.ID, oldRoot.ID)
	end := func(id uuid.UUID) {
		t.Helper()
		exec("UPDATE connections SET status = 'failed', ended_at = now() WHERE org_id = $1 AND id = $2", acme.ID, id)
	}

	// For each kind, a policy that names only it and one that names more.
	only, more := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for kind, cols := range map[string]string{
		"access":  "effect) VALUES ($1, $2, $3, 'allow')",
		"command": "priority, action, match, patterns) VALUES ($1, $2, $3, 10, 'deny', 'contains', '{rm}')",
	} {
		only[kind], more[kind] = uuid.New(), uuid.New()
		exec("INSERT INTO "+kind+"_policies (id, org_id, name, "+cols, only[kind], acme.ID, "only it")
		exec("INSERT INTO "+kind+"_policies (id, org_id, name, "+cols, more[kind], acme.ID, "both")
		exec("INSERT INTO "+kind+"_policy_targets (org_id, policy_id, asset_id) VALUES ($1, $2, $3)", acme.ID, only[kind], old.ID)
		exec("INSERT INTO "+kind+"_policy_targets (org_id, policy_id, account_id) VALUES ($1, $2, $3), ($1, $2, $4)", acme.ID, more[kind], oldRoot.ID, otherRoot.ID)
	}

	d, err := s.AssetDeletion(ctx, acme.ID, old.ID)
	if err != nil || d.Sessions != 1 || d.OpenSessions != 2 || d.PoliciesChanged != 2 || d.PoliciesDeleted != 2 || len(d.Zones) != 0 {
		t.Errorf("preview: %+v %v", d, err)
	}
	end(conn)
	if err := deleteAsset(t, db, s, ctx, nil, acme.ID, old.ID, false); !errors.Is(err, ErrOpenSessions) {
		t.Errorf("a session goes through it: %v", err)
	}
	end(through)

	// The jump host of a zone stays.
	if _, err := s.CreateZone(ctx, acme.ID, ZoneCreate{Name: "dmz", JumpAccount: jumpRoot.ID}); err != nil {
		t.Fatal(err)
	}
	if err := deleteAsset(t, db, s, ctx, nil, acme.ID, jump.ID, false); !errors.Is(err, ErrJumpHost) {
		t.Errorf("jump host: %v", err)
	}
	if d, err := s.AssetDeletion(ctx, acme.ID, jump.ID); err != nil || len(d.Zones) != 1 || d.Zones[0] != "dmz" {
		t.Errorf("preview of a jump host: %+v %v", d, err)
	}

	if err := deleteAsset(t, db, s, ctx, nil, acme.ID, old.ID, false); err != nil {
		t.Fatal(err)
	}
	if n := count("SELECT count(*) FROM assets WHERE org_id = $1", acme.ID); n != 2 {
		t.Errorf("%d assets left", n)
	}
	if n := count(`SELECT count(*) FROM connections c JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
		JOIN history_accounts x ON x.org_id = c.org_id AND x.id = c.account_id
		WHERE c.org_id = $1 AND c.id = $2 AND a.name = 'old-01' AND x.username = 'root'`, acme.ID, conn); n != 1 {
		t.Error("the history lost the session or its names")
	}
	for kind := range only {
		if n := count("SELECT count(*) FROM "+kind+"_policies WHERE org_id = $1 AND id = $2", acme.ID, only[kind]); n != 0 {
			t.Errorf("%s policy left without a target", kind)
		}
		if n := count("SELECT count(*) FROM "+kind+"_policy_targets WHERE org_id = $1 AND policy_id = $2", acme.ID, more[kind]); n != 1 {
			t.Errorf("%s policy: %d targets", kind, n)
		}
	}
	if n := count("SELECT version FROM command_policies WHERE org_id = $1 AND id = $2", acme.ID, more["command"]); n != 2 {
		t.Errorf("command policy version %d", n)
	}

	// Nor is that of an asset that still exists, whatever is recorded.
	exec(`INSERT INTO deleted_assets (org_id, id, name, address, platform, history, deleted_by)
		VALUES ($1, $2, 'other-01', '10.0.0.1', 'linux', 'erasing', '{}')`, acme.ID, other.ID)
	if n := count("SELECT bastionos_erase_connections($1, $2, $3)", acme.ID, other.ID, []uuid.UUID{through}); n != 0 {
		t.Error("the history of a live asset was erased")
	}
	if n := count("SELECT bastionos_finish_erasure($1, $2)::int", acme.ID, other.ID); n != 0 {
		t.Error("the erasure of a live asset ended")
	}

	// Kept history is not erasable, and nothing new starts on the asset.
	if n := count("SELECT bastionos_erase_connections($1, $2, $3)", acme.ID, old.ID, []uuid.UUID{conn}); n != 0 {
		t.Error("a kept history was erased")
	}
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
			VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', now())`, uuid.New(), acme.ID, user.ID, old.ID, oldRoot.ID)
		return err
	}); err == nil {
		t.Error("a connection to a deleted asset was accepted")
	}
	// The database itself keeps an account the history refers to.
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM accounts WHERE org_id = $1 AND id = $2", acme.ID, otherRoot.ID)
		return err
	}); err == nil {
		t.Error("an account with history was deleted")
	}

	// The name is free again.
	newAsset("old-01")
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

// lockedVault checks, before each destruction, that the asset is locked:
// a connection reads it FOR SHARE before it is recorded.
type lockedVault struct {
	*memVault
	calls int
	check func() error
}

func (l *lockedVault) DestroyAll(ctx context.Context, path string) error {
	l.calls++
	if err := l.check(); err != nil {
		return err
	}
	return l.memVault.DestroyAll(ctx, path)
}

// A refused deletion destroys no secret, and nothing can make it refused
// once a secret is destroyed.
func TestDeleteAssetRefusedKeepsSecrets(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	user, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	v := newMemVault()
	a, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	var accounts []uuid.UUID
	for _, name := range []string{"root", "deploy"} {
		c, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: name, CredentialType: CredentialPassword})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetSecret(ctx, v, acme.ID, c.ID, Secret{Password: "pw"}); err != nil {
			t.Fatal(err)
		}
		accounts = append(accounts, c.ID)
	}
	lv := &lockedVault{memVault: v, check: func() error {
		err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "SELECT 1 FROM assets WHERE org_id = $1 AND id = $2 FOR SHARE NOWAIT", acme.ID, a.ID)
			return err
		})
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "55P03" {
			t.Errorf("the asset is not locked while its secrets go: %v", err)
		}
		return nil
	}}
	refused := func(want error) {
		t.Helper()
		if err := deleteAsset(t, db, s, ctx, lv, acme.ID, a.ID, false); !errors.Is(err, want) {
			t.Errorf("deleted: %v, want %v", err, want)
		}
		for _, id := range accounts {
			if c, err := s.GetAccount(ctx, acme.ID, id); err != nil || !c.HasSecret || len(v.live(SecretPath(acme.ID, id))) != 1 {
				t.Errorf("%v: account %+v %v", want, c, err)
			}
		}
		if lv.calls != 0 {
			t.Errorf("%v: %d destructions", want, lv.calls)
		}
	}
	run := func(sql string, args ...any) {
		t.Helper()
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	conn := uuid.New()
	run(`INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', now() + interval '1 minute')`, conn, acme.ID, user.ID, a.ID, accounts[0])
	refused(ErrOpenSessions)
	run("UPDATE connections SET status = 'failed', ended_at = now() WHERE org_id = $1 AND id = $2", acme.ID, conn)
	// A rotation that runs on either account.
	run(`INSERT INTO account_rotations (id, org_id, account_id, requested_by, status, pending_version, created_at)
		VALUES ($1, $2, $3, $4, 'pending', 2, now())`, uuid.New(), acme.ID, accounts[1], user.ID)
	refused(ErrRotationOpen)
	run("UPDATE account_rotations SET status = 'failed', started_at = now(), ended_at = now() WHERE org_id = $1", acme.ID)

	// Asked by someone who then hangs up: it still goes to its end.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := deleteAsset(t, db, s, gone, lv, acme.ID, a.ID, false); err != nil {
		t.Fatal(err)
	}
	if lv.calls != 2 || len(v.live(SecretPath(acme.ID, accounts[0])))+len(v.live(SecretPath(acme.ID, accounts[1]))) != 0 {
		t.Errorf("%d destructions", lv.calls)
	}
}
