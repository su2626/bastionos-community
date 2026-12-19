// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestModuleRotations covers the rotations Secrets Autopilot asks for
// (ADR-0077): who they run as, the gateway's claim without a ticket, the
// outcome the module reads, and the rotations no gateway claims.
func TestModuleRotations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	aliceS := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &rotationVault{wrappingVault: wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}},
		passwords: map[int]string{}, destroyed: map[int]bool{}}
	a.srv.Vault = v
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Secrets, conns.Permissions = v, v, a.authz
	a.srv.Connections = conns
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}
	lic := testLicense(t, a, "pro-active", alice.ID)
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: entitlements{lic}, Log: discard, Rotations: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}
	aw := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/access-workflow", org: acme.ID}

	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+account.String()+"/secret", `{"password":"first password"}`), http.StatusNoContent, "")
	rec = aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`","`+bob.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	policy := decodeID(t, rec.Body.String())

	ask := func(user uuid.UUID, reference string) string {
		b, _ := json.Marshal(moduleapi.RotationCreate{Account: account, User: user, Reference: reference})
		return string(b)
	}
	// The catalog finds the password accounts on SSH assets.
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"credential_type":"password","protocol":"ssh"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), account.String()) || !strings.Contains(rec.Body.String(), `"credential_type":"password"`) {
		t.Fatalf("catalog: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"platform":"linux"`) {
		t.Fatalf("catalog platform: %s", rec.Body)
	}
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"platforms":["windows","postgresql"]}`)
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), account.String()) {
		t.Fatalf("catalog of other platforms: %s", rec.Body)
	}
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"platforms":["linux"]}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), account.String()) {
		t.Fatalf("catalog of linux: %s", rec.Body)
	}
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"credential_type":"ssh_key"}`)
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), account.String()) {
		t.Fatalf("catalog of keys: %s", rec.Body)
	}

	// Only Secrets Autopilot; as a member who may change secrets and
	// connect to the account now.
	expect(t, aw.do(http.MethodPost, "/rotations", ask(alice.ID, "run-1")), http.StatusForbidden, "FORBIDDEN")
	expect(t, sa.do(http.MethodPost, "/rotations", ask(alice.ID, "")), http.StatusBadRequest, "")
	expect(t, sa.do(http.MethodPost, "/rotations", `{"account_id":"`+account.String()+`","user_id":"`+alice.ID.String()+`","reference":"r","length":8}`),
		http.StatusBadRequest, "")
	expect(t, sa.do(http.MethodPost, "/rotations", ask(bob.ID, "run-1")), http.StatusForbidden, "USER_NOT_ALLOWED")
	expect(t, sa.do(http.MethodPost, "/rotations", ask(carol.ID, "run-1")), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, sa.do(http.MethodPost, "/rotations", ask(uuid.New(), "run-1")), http.StatusNotFound, "NOT_FOUND")

	begin := func(reference string) moduleapi.Rotation {
		t.Helper()
		rec := sa.do(http.MethodPost, "/rotations", ask(alice.ID, reference))
		expect(t, rec, http.StatusCreated, "")
		r := decode[moduleapi.Rotation](t, rec)
		if r.Status != inventory.RotationPending || r.Reference != reference || r.User != alice.ID || r.Account != account {
			t.Fatalf("rotation: %s", rec.Body)
		}
		return r
	}
	get := func(id uuid.UUID) moduleapi.Rotation {
		t.Helper()
		rec := sa.do(http.MethodGet, "/rotations/"+id.String(), "")
		expect(t, rec, http.StatusOK, "")
		return decode[moduleapi.Rotation](t, rec)
	}
	claim := func() *gatewayapi.Grant {
		t.Helper()
		rec := gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true})
		if rec.Code == http.StatusNoContent {
			return nil
		}
		expect(t, rec, http.StatusOK, "")
		g := decode[gatewayapi.Grant](t, rec)
		return &g
	}
	path := "orgs/" + acme.ID.String() + "/accounts/" + account.String()

	r1 := begin("run-1")
	expect(t, sa.do(http.MethodPost, "/rotations", ask(alice.ID, "run-2")), http.StatusConflict, "ROTATION_IN_PROGRESS")
	expect(t, aw.do(http.MethodGet, "/rotations/"+r1.ID.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{WaitSeconds: 21}), http.StatusBadRequest, "")
	// A gateway claims it: a grant of mode rotate with both passwords.
	g := claim()
	if g == nil || g.Mode != connect.ModeRotate || g.Rotation == nil || g.Rotation.ID != r1.ID || g.Credential.Path != path ||
		g.Credential.Version != 1 || g.Rotation.NewPassword.Version != 2 || g.Username != "root" {
		t.Fatalf("claimed: %+v", g)
	}
	if claim() != nil {
		t.Fatal("claimed twice")
	}
	if r := get(r1.ID); r.Status != inventory.RotationRunning || r.StartedAt == nil {
		t.Fatalf("running: %+v", r)
	}
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")
	if r := get(r1.ID); r.Status != inventory.RotationSucceeded || r.EndedAt == nil {
		t.Fatalf("succeeded: %+v", r)
	}

	// The decision is made again when a gateway claims it: access withdrawn
	// meanwhile fails it, and nothing runs.
	r2 := begin("run-2")
	expect(t, aliceS.do(http.MethodDelete, base+"/access-policies/"+policy.String(), ""), http.StatusNoContent, "")
	if claim() != nil {
		t.Fatal("claimed without access")
	}
	if r := get(r2.ID); r.Status != inventory.RotationFailed || r.Reason != connect.RotationAccessDenied {
		t.Fatalf("refused: %+v", r)
	}
	if !v.destroyed[3] {
		t.Fatalf("the refused rotation's password is kept: %v", v.destroyed)
	}

	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")

	// The owner who lost secrets:write meanwhile no longer rotates.
	r2b := begin("run-2b")
	conns.Permissions = noPermissions{}
	if claim() != nil {
		t.Fatal("claimed without secrets:write")
	}
	conns.Permissions = a.authz
	if r := get(r2b.ID); r.Status != inventory.RotationFailed || r.Reason != connect.RotationNotAllowed {
		t.Fatalf("not allowed: %+v", r)
	}

	// Nobody claims it: it fails, nothing ran.
	r3 := begin("run-3")
	if n, err := inv.SweepRotationsQueued(ctx, v, time.Hour, 0, time.Hour); err != nil || n != 1 {
		t.Fatalf("swept: %d %v", n, err)
	}
	if r := get(r3.ID); r.Status != inventory.RotationFailed || r.Reason != inventory.RotationNoGateway {
		t.Fatalf("unclaimed: %+v", r)
	}
	// Another organization's rotation is not this one's.
	other, err := a.iam.CreateOrganization(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, (&moduleClient{t: t, mux: mmux, peer: sa.peer, org: other.ID}).do(http.MethodGet, "/rotations/"+r3.ID.String(), ""),
		http.StatusNotFound, "NOT_FOUND")

	// Its start names the module, and the decision no console session.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	starts, decisions := 0, 0
	for _, r := range recs {
		var env struct {
			Schema    string `json:"schema"`
			SessionID string `json:"session_id"`
			Actor     struct{ ID string }
			Data      map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		switch {
		case env.Data["action"] == "secret.rotation.start" && env.Data["module"] == "secrets-autopilot":
			starts++
			if env.Actor.ID != "module/secrets-autopilot" {
				t.Fatalf("start actor: %+v", env)
			}
		case env.Schema == connect.AccessDecision && env.SessionID == "":
			decisions++
		}
	}
	if starts != 4 || decisions != 2 {
		t.Fatalf("audited %d starts, %d decisions without a session", starts, decisions)
	}
}

// noPermissions grants nothing.
type noPermissions struct{}

func (noPermissions) Permissions(context.Context, uuid.UUID, iam.User) (authz.Set, error) {
	return authz.Set{}, nil
}
