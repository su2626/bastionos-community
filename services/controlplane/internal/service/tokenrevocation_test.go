// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// What a session handed out ends with it: a database connection token (up
// to 24 hours) and a terminal ticket issued from a stolen session open
// nothing once an administrator resets the password or disables the user,
// and re-enabling the user does not bring them back.
func TestPasswordResetRevokesConnectionTokens(t *testing.T) {
	a := newTestAPI(t)
	a.databaseProtocols()
	ctx := t.Context()
	acme, _ := a.iam.CreateOrganization(ctx, "acme", "Acme")
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	alice, bobC, carolC := a.login("alice"), a.login("bob"), a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	appRO := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, appRO, inventory.Secret{Password: "database password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`","`+carol.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return dbGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	type token struct {
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}
	issue := func(s *session) token {
		t.Helper()
		rec := s.do(http.MethodPost, base+"/database-tokens", `{"account":"app_ro","asset":"pg-prod","ttl_minutes":1440}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[token](t, rec)
	}
	open := func(tk token) int {
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: tk.Token, User: tk.UserName, Protocol: "postgresql", ClientAddress: "198.51.100.66"}).Code
	}
	// A terminal ticket of user not yet redeemed, as the console issues it.
	ticket := func(user uuid.UUID) {
		t.Helper()
		digest := sha256.Sum256([]byte(uuid.NewString()))
		err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			var sess uuid.UUID
			if err := tx.QueryRow(ctx, "SELECT id FROM sessions WHERE user_id = $1 LIMIT 1", user).Scan(&sess); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, created_at, expires_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`, digest[:], acme.ID, sess, user, appRO, time.Now(), time.Now().Add(connect.TicketTTL))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	tickets := func(user uuid.UUID) (n int) {
		t.Helper()
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM terminal_tickets WHERE org_id = $1 AND user_id = $2", acme.ID, user).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Whoever holds bob's session mints a 24-hour token and a ticket.
	stolen, other := issue(bobC), issue(carolC)
	ticket(bob.ID)
	ticket(carol.ID)
	if code := open(stolen); code != http.StatusOK {
		t.Fatalf("token before the reset: %d", code)
	}

	// The administrator resets bob's password: sessions, tokens and tickets end.
	expect(t, alice.do(http.MethodPut, base+"/members/"+bob.ID.String()+"/password", `{"password":"password of bob"}`), http.StatusNoContent, "")
	expect(t, bobC.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	if code := open(stolen); code != http.StatusUnauthorized {
		t.Errorf("token redeemed after the password reset: %d", code)
	}
	if n := tickets(bob.ID); n != 0 {
		t.Errorf("%d terminal tickets left after the password reset", n)
	}
	// Another user's are untouched.
	if code := open(other); code != http.StatusOK {
		t.Errorf("another user's token after the reset: %d", code)
	}
	if n := tickets(carol.ID); n != 1 {
		t.Errorf("another user's tickets after the reset: %d", n)
	}
	// The change's audit event counts what it revoked.
	var counted bool
	if err := a.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1
			AND convert_from(envelope, 'UTF8') LIKE '%set_password%' AND convert_from(envelope, 'UTF8') ~ '"database_tokens_revoked": ?1\M'
			AND convert_from(envelope, 'UTF8') ~ '"terminal_tickets_revoked": ?1\M')`, store.SystemOrgID).Scan(&counted)
	}); err != nil {
		t.Fatal(err)
	}
	if !counted {
		t.Error("set_password event without the revoked token and ticket")
	}

	// A new session's token works; disabling the user ends it for good.
	bobC = a.login("bob")
	fresh := issue(bobC)
	ticket(bob.ID)
	if code := open(fresh); code != http.StatusOK {
		t.Fatalf("new token: %d", code)
	}
	disabled, active := iam.StatusDisabled, iam.StatusActive
	if _, err := a.iam.UpdateUser(ctx, bob.ID, iam.UserUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.iam.UpdateUser(ctx, bob.ID, iam.UserUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	if code := open(fresh); code != http.StatusUnauthorized {
		t.Errorf("token redeemed after the user was disabled and enabled again: %d", code)
	}
	if n := tickets(bob.ID); n != 0 {
		t.Errorf("%d terminal tickets left after the user was disabled", n)
	}
}

// Removing a member from an organization revokes, in the same transaction,
// the database tokens and terminal tickets they hold there: making them a
// member again before the tokens expire does not bring them back. Another
// member's are untouched.
func TestRemoveMemberRevokesConnectionTokens(t *testing.T) {
	a := newTestAPI(t)
	a.databaseProtocols()
	ctx := t.Context()
	acme, _ := a.iam.CreateOrganization(ctx, "acme", "Acme")
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	alice, bobC, carolC := a.login("alice"), a.login("bob"), a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	appRO := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`","`+carol.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`"]}}`),
		http.StatusCreated, "")
	a.srv.Connections = connect.New(a.db, inventory.New(a.db))
	for _, s := range []*session{bobC, carolC} {
		expect(t, s.do(http.MethodPost, base+"/database-tokens", `{"account":"app_ro","asset":"pg-prod","ttl_minutes":1440}`), http.StatusCreated, "")
	}
	for _, user := range []uuid.UUID{bob.ID, carol.ID} {
		digest := sha256.Sum256([]byte(uuid.NewString()))
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, created_at, expires_at)
				SELECT $1, $2, (SELECT id FROM sessions WHERE user_id = $3 LIMIT 1), $3, $4, $5, $6`,
				digest[:], acme.ID, user, appRO, time.Now(), time.Now().Add(connect.TicketTTL))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// live counts user's database tokens not revoked and terminal tickets.
	live := func(user uuid.UUID) (tokens, tickets int) {
		t.Helper()
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM database_tokens WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL),
				(SELECT count(*) FROM terminal_tickets WHERE org_id = $1 AND user_id = $2)`, acme.ID, user).Scan(&tokens, &tickets)
		}); err != nil {
			t.Fatal(err)
		}
		return tokens, tickets
	}
	if tokens, tickets := live(bob.ID); tokens != 1 || tickets != 1 {
		t.Fatalf("before the removal: %d tokens, %d tickets", tokens, tickets)
	}

	if err := a.iam.RemoveMember(ctx, acme.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddMember(ctx, acme.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	if tokens, tickets := live(bob.ID); tokens != 0 || tickets != 0 {
		t.Errorf("a removed member keeps %d database tokens and %d terminal tickets", tokens, tickets)
	}
	if tokens, tickets := live(carol.ID); tokens != 1 || tickets != 1 {
		t.Errorf("another member's after the removal: %d tokens, %d tickets", tokens, tickets)
	}
	var counted bool
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1
			AND convert_from(envelope, 'UTF8') ~ '"database_tokens_revoked": ?1\M'
			AND convert_from(envelope, 'UTF8') ~ '"terminal_tickets_revoked": ?1\M')`, acme.ID).Scan(&counted)
	}); err != nil {
		t.Fatal(err)
	}
	if !counted {
		t.Error("member removal event without the revoked token and ticket")
	}
}
