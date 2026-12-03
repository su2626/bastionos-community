// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// rotationVault is a wrapping vault that remembers the passwords written
// and the versions destroyed.
type rotationVault struct {
	wrappingVault
	mu        sync.Mutex
	passwords map[int]string
	keys      map[int]string // private keys written, when set
	destroyed map[int]bool
}

func (v *rotationVault) Write(ctx context.Context, path string, d map[string]any) (int, error) {
	n, err := v.wrappingVault.Write(ctx, path, d)
	v.mu.Lock()
	defer v.mu.Unlock()
	if pw, ok := d["password"].(string); ok {
		v.passwords[n] = pw
	}
	if key, ok := d["private_key"].(string); ok && v.keys != nil {
		v.keys[n] = key
	}
	return n, err
}

func (v *rotationVault) DestroyVersions(_ context.Context, _ string, versions []int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, n := range versions {
		v.destroyed[n] = true
	}
	return nil
}

type rotationJSON struct {
	ID           uuid.UUID  `json:"id"`
	AccountID    uuid.UUID  `json:"account_id"`
	RequestedBy  uuid.UUID  `json:"requested_by"`
	Status       string     `json:"status"`
	ConnectionID *uuid.UUID `json:"connection_id"`
	Reason       string     `json:"reason"`
	ResolvedBy   *uuid.UUID `json:"resolved_by"`
}

// TestPasswordRotation covers manual rotation (ADR-0070): who may rotate,
// the pending password handed to the gateway beside the current one, the
// outcomes it reports, uncertain rotations resolved or superseded, and
// the rotations nobody reports.
func TestPasswordRotation(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	aliceS, bobS := a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &rotationVault{wrappingVault: wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}},
		passwords: map[int]string{}, destroyed: map[int]bool{}}
	a.srv.Vault = v
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Secrets = v, v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"deploy","credential_type":"ssh_key"}`)
	expect(t, rec, http.StatusCreated, "")
	keyAccount := decodeID(t, rec.Body.String())
	rotations := base + "/accounts/" + account.String() + "/rotations"
	secret := base + "/accounts/" + account.String() + "/secret"

	// No secret yet: nothing to rotate.
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusConflict, "NOT_ROTATABLE")
	expect(t, aliceS.do(http.MethodPut, secret, `{"password":"first password"}`), http.StatusNoContent, "")
	expect(t, aliceS.do(http.MethodPost, base+"/accounts/"+keyAccount.String()+"/rotations", `{}`), http.StatusConflict, "NOT_ROTATABLE")
	// secrets:write is needed; so is access to the account.
	expect(t, bobS.do(http.MethodPost, rotations, `{}`), http.StatusForbidden, "")
	expect(t, bobS.do(http.MethodGet, rotations, ""), http.StatusForbidden, "")
	expect(t, aliceS.do(http.MethodPost, rotations, `{"length":8}`), http.StatusBadRequest, "")

	secretRef := func() string {
		t.Helper()
		var ref string
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT secret_ref FROM accounts WHERE org_id = $1 AND id = $2", acme.ID, account).Scan(&ref)
		}); err != nil {
			t.Fatal(err)
		}
		return ref
	}
	path := "orgs/" + acme.ID.String() + "/accounts/" + account.String()
	begin := func() (rotationJSON, string) {
		t.Helper()
		rec := aliceS.do(http.MethodPost, rotations, `{}`)
		expect(t, rec, http.StatusCreated, "")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
		}
		out := decode[struct {
			Rotation rotationJSON `json:"rotation"`
			Ticket   string       `json:"ticket"`
		}](t, rec)
		if out.Rotation.Status != inventory.RotationPending || out.Ticket == "" || out.Rotation.RequestedBy != alice.ID {
			t.Fatalf("rotation: %+v", out)
		}
		return out.Rotation, out.Ticket
	}
	redeem := func(ticket string) gatewayapi.Grant {
		t.Helper()
		rec := gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket, EnforcesActions: true, Modes: true, Exec: true, Rotations: true})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.Grant](t, rec)
	}
	report := func(g gatewayapi.Grant, outcome, reason string) {
		t.Helper()
		expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: outcome, Reason: reason}),
			http.StatusNoContent, "")
	}
	list := func() []rotationJSON {
		t.Helper()
		rec := aliceS.do(http.MethodGet, rotations, "")
		expect(t, rec, http.StatusOK, "")
		return decode[struct {
			Items []rotationJSON `json:"items"`
		}](t, rec).Items
	}

	// A gateway that does not rotate is refused, and the rotation fails at
	// once: nothing ran, the new password is destroyed.
	r1, t1 := begin()
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusConflict, "ROTATION_IN_PROGRESS")
	expect(t, aliceS.do(http.MethodPut, secret, `{"password":"other"}`), http.StatusConflict, "ROTATION_IN_PROGRESS")
	expect(t, aliceS.do(http.MethodDelete, secret, ""), http.StatusConflict, "ROTATION_IN_PROGRESS")
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t1, EnforcesActions: true, Modes: true, Exec: true}),
		http.StatusConflict, "GATEWAY_OUTDATED")
	if got := list(); len(got) != 1 || got[0].ID != r1.ID || got[0].Status != inventory.RotationFailed || got[0].Reason != "gateway_outdated" {
		t.Fatalf("rotations: %+v", got)
	}
	if !v.destroyed[2] || secretRef() != path+"@1" {
		t.Fatalf("failed rotation: destroyed %v, secret_ref %s", v.destroyed, secretRef())
	}

	// A rotation that succeeds: the gateway gets the current password and
	// the new one, both of the account; the new one becomes the secret.
	_, t2 := begin()
	g := redeem(t2)
	if g.Mode != connect.ModeRotate || g.Rotation == nil || g.Credential.Path != path || g.Credential.Version != 1 ||
		g.Rotation.NewPassword.Path != path || g.Rotation.NewPassword.Version != 3 {
		t.Fatalf("grant: %+v (rotation %+v)", g, g.Rotation)
	}
	if pw := v.passwords[3]; len(pw) != inventory.DefaultPasswordLength {
		t.Fatalf("new password of %d characters", len(pw))
	}
	// Used once.
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t2, EnforcesActions: true, Modes: true, Exec: true, Rotations: true}),
		http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: "maybe"}),
		http.StatusConflict, "CONNECTION_STATE")
	report(g, connect.RotationSucceeded, "")
	if secretRef() != path+"@3" {
		t.Fatalf("secret_ref after the rotation: %s", secretRef())
	}
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationFailed}),
		http.StatusConflict, "CONNECTION_STATE")
	if got := list(); len(got) != 2 || got[0].Status != inventory.RotationSucceeded || got[0].ConnectionID == nil || *got[0].ConnectionID != g.ID {
		t.Fatalf("rotations: %+v", got)
	}

	// Uncertain, then the secret replaced by hand: superseded.
	_, t3 := begin()
	report(redeem(t3), connect.RotationUncertain, "passwd_connection_lost")
	expect(t, aliceS.do(http.MethodPut, secret, `{"password":"set by hand"}`), http.StatusNoContent, "")
	if got := list(); got[0].Status != inventory.RotationSuperseded || got[0].ResolvedBy == nil || *got[0].ResolvedBy != alice.ID {
		t.Fatalf("superseded: %+v", got[0])
	}
	hand := secretRef()

	// Uncertain, resolved: the old password, then the new one.
	r4, t4 := begin()
	report(redeem(t4), connect.RotationUncertain, "verify_unreachable")
	resolve := func(id uuid.UUID, which string, status int, code string) {
		t.Helper()
		expect(t, aliceS.do(http.MethodPost, rotations+"/"+id.String()+"/resolve", `{"password":"`+which+`"}`), status, code)
	}
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusConflict, "ROTATION_IN_PROGRESS")
	resolve(r4.ID, "maybe", http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, rotations+"/"+r4.ID.String()+"/resolve", `{"password":"old"}`), http.StatusForbidden, "")
	resolve(r4.ID, "old", http.StatusOK, "")
	resolve(r4.ID, "new", http.StatusConflict, "ROTATION_STATE")
	if got := list(); got[0].Status != inventory.RotationFailed || got[0].Reason != inventory.RotationResolvedOld || secretRef() != hand {
		t.Fatalf("resolved old: %+v, %s", got[0], secretRef())
	}
	r5, t5 := begin()
	g5 := redeem(t5)
	report(g5, connect.RotationUncertain, "verify_unreachable")
	resolve(r5.ID, "new", http.StatusOK, "")
	if want := path + "@" + strconv.Itoa(g5.Rotation.NewPassword.Version); secretRef() != want {
		t.Fatalf("resolved new: %s, want %s", secretRef(), want)
	}
	expect(t, aliceS.do(http.MethodPost, base+"/accounts/"+keyAccount.String()+"/rotations/"+r5.ID.String()+"/resolve", `{"password":"old"}`),
		http.StatusNotFound, "")

	// Nobody reports: a ticket never used fails the rotation; a gateway
	// that took the new password and went silent leaves it uncertain.
	r6, _ := begin()
	if n, err := inv.SweepRotations(ctx, v, 0, 0); err != nil || n != 1 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	r7, t7 := begin()
	redeem(t7)
	if n, err := inv.SweepRotations(ctx, v, 0, 0); err != nil || n != 1 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	got := list()
	if got[0].ID != r7.ID || got[0].Status != inventory.RotationUncertain || got[0].Reason != inventory.RotationGatewayLost ||
		got[1].ID != r6.ID || got[1].Status != inventory.RotationFailed || got[1].Reason != inventory.RotationTicketExpired {
		t.Fatalf("swept: %+v", got[:2])
	}

	// Without access to the account any more, a rotation is refused.
	resolve(r7.ID, "old", http.StatusOK, "")
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"no shell","effect":"deny","protocols":["ssh"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusForbidden, "ACCESS_DENIED")

	// Each outcome is audited, never with a password.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	starts, ends := 0, 0
	for _, r := range recs {
		env := string(r.Envelope)
		for _, pw := range v.passwords {
			if strings.Contains(env, pw) {
				t.Fatal("a password in the audit trail")
			}
		}
		if strings.Contains(env, `"secret.rotation.start"`) {
			starts++
		}
		if strings.Contains(env, `"secret.rotate"`) {
			ends++
		}
	}
	if starts != 7 || ends != 10 {
		t.Fatalf("audited: %d starts, %d ends", starts, ends)
	}
}
