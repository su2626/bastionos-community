// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// TestAssetDeletionRequests covers ADR-0165: who disables, who asks, one
// request at a time, who approves, and what is refused.
func TestAssetDeletionRequests(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "oscar", authz.RoleOrgOperator)
	samUser := a.user(acme.ID, "sam", authz.RoleOrgSupervisor)
	bobUser := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "carl", "")
	writer := a.user(acme.ID, "wes", "")
	alice, oscar, sam, bob, carl := a.login("alice"), a.login("oscar"), a.login("sam"), a.login("bob"), a.login("carl")
	base := "/api/v1/orgs/" + acme.ID.String()
	requests := base + "/asset-deletion-requests"
	asset := func(name string) string {
		t.Helper()
		rec := alice.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.1","platform":"linux"}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String()).String()
		expect(t, alice.do(http.MethodPost, base+"/assets/"+id+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
		return id
	}
	ask := func(by *session, id, body string, status int, code string) string {
		t.Helper()
		rec := by.do(http.MethodPost, base+"/assets/"+id+"/deletion-requests", body)
		expect(t, rec, status, code)
		if status != http.StatusCreated {
			return ""
		}
		return requests + "/" + decodeID(t, rec.Body.String()).String()
	}
	list := func(by *session, view string) []apigen.AssetDeletionRequest {
		t.Helper()
		rec := by.do(http.MethodGet, requests+"?view="+view, "")
		expect(t, rec, http.StatusOK, "")
		return decode[apigen.AssetDeletionRequestPage](t, rec).Items
	}
	web := asset("web-01")
	path := base + "/assets/" + web

	// Disabling is its own right.
	role := uuid.MustParse(a.customRole(t, acme.ID, "Writers", "assets:read", "assets:write"))
	if _, err := a.authz.BindCustom(ctx, acme.ID, role, writer.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	wes := a.login("wes")
	expect(t, wes.do(http.MethodPatch, path, `{"description":"front"}`), http.StatusOK, "")
	expect(t, wes.do(http.MethodPatch, path, `{"status":"disabled"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, wes.do(http.MethodPatch, path, `{"description":"x","status":"disabled"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, sam.do(http.MethodPatch, path, `{"status":"disabled"}`), http.StatusForbidden, "FORBIDDEN")
	rec := wes.do(http.MethodPost, base+"/asset-csv", `{"csv":"name,address,platform,status\nweb-01,10.0.0.1,linux,disabled\n","update_existing":true}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), "STATUS_NOT_ALLOWED") {
		t.Errorf("disabled by an import: %s", rec.Body)
	}
	// Nobody deletes directly.
	if rec := alice.do(http.MethodDelete, path, ""); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Errorf("DELETE: %d", rec.Code)
	}

	// Whoever sees the asset asks; bob only once a rule opens it to him.
	ask(bob, web, `{"reason":"old"}`, http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodPost, base+"/access-policies", `{"name":"bob","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+
		bobUser.ID.String()+`"]},"targets":{"assets":["`+web+`"]}}`), http.StatusCreated, "")
	ask(carl, web, `{"reason":"old"}`, http.StatusNotFound, "NOT_FOUND")
	ask(bob, web, `{"reason":"  "}`, http.StatusBadRequest, "VALIDATION_FAILED")
	ask(bob, web, `{"reason":"old","history":"shred"}`, http.StatusBadRequest, "")
	first := ask(bob, web, `{"reason":"old"}`, http.StatusCreated, "")

	// The others are told, and cannot ask again.
	ask(oscar, web, `{"reason":"old too"}`, http.StatusConflict, "DELETION_ALREADY_REQUESTED")
	ask(bob, web, `{"reason":"again"}`, http.StatusConflict, "DELETION_ALREADY_REQUESTED")
	rec = oscar.do(http.MethodGet, path, "")
	expect(t, rec, http.StatusOK, "")
	if p := decode[apigen.Asset](t, rec).PendingDeletion; p == nil || p.Mine || p.RequestedByUsername == nil || *p.RequestedByUsername != "bob" {
		t.Errorf("pending on the asset: %+v", p)
	}
	if rec = alice.do(http.MethodGet, base+"/assets", ""); !strings.Contains(rec.Body.String(), `"pending_deletion"`) {
		t.Errorf("pending on the list: %s", rec.Body)
	}
	rec = bob.do(http.MethodGet, base+"/my-access", "")
	expect(t, rec, http.StatusOK, "")
	if items := decode[apigen.MyAccess](t, rec).Items; len(items) != 1 || items[0].PendingDeletion == nil || !items[0].PendingDeletion.Mine {
		t.Errorf("pending on my access: %s", rec.Body)
	}

	// Lists.
	if l := list(bob, "mine"); len(l) != 1 || l[0].MayDecide {
		t.Errorf("bob's own: %+v", l)
	}
	if len(list(bob, "to_review"))+len(list(oscar, "to_review"))+len(list(sam, "mine")) != 0 {
		t.Error("lists of who may not approve")
	}
	if l := list(sam, "to_review"); len(l) != 1 || !l[0].MayDecide || l[0].MayEraseHistory || l[0].AssetStatus == nil || *l[0].AssetStatus != "active" {
		t.Errorf("to review: %+v", l)
	}
	if len(list(oscar, "all")) != 1 {
		t.Error("all")
	}
	expect(t, bob.do(http.MethodGet, requests+"?view=all", ""), http.StatusForbidden, "FORBIDDEN")

	// Refusing needs a word, and frees the asset for another request.
	expect(t, oscar.do(http.MethodPost, first+"/deny", `{"comment":"no"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, sam.do(http.MethodPost, first+"/deny", `{}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, sam.do(http.MethodPost, first+"/deny", `{"comment":"still used"}`), http.StatusOK, "")
	expect(t, sam.do(http.MethodPost, first+"/deny", `{"comment":"still used"}`), http.StatusConflict, "REQUEST_DECIDED")
	second := ask(bob, web, `{"reason":"old"}`, http.StatusCreated, "")
	expect(t, sam.do(http.MethodPost, second+"/cancel", ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bob.do(http.MethodPost, second+"/cancel", ""), http.StatusOK, "")
	expect(t, sam.do(http.MethodPost, second+"/approve", ""), http.StatusConflict, "REQUEST_DECIDED")

	// Nobody approves their own request while somebody else can; only a
	// disabled asset goes; a token approves nothing.
	third := ask(sam, web, `{"reason":"replaced","history":"erase"}`, http.StatusCreated, "")
	if len(list(sam, "to_review")) != 0 {
		t.Error("one's own request to review")
	}
	expect(t, alice.do(http.MethodPost, third+"/approve", ""), http.StatusConflict, "ASSET_NOT_DISABLED")
	expect(t, oscar.do(http.MethodPatch, path, `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, sam.do(http.MethodPost, third+"/cancel", ""), http.StatusOK, "")
	third = ask(sam, web, `{"reason":"replaced"}`, http.StatusCreated, "")
	expect(t, sam.do(http.MethodPost, third+"/approve", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, sam.do(http.MethodPost, third+"/deny", `{"comment":"no"}`), http.StatusForbidden, "FORBIDDEN")
	token := newToken(t, alice, `{"name":"inventory","preset":"custom","permissions":["assets:read","assets:delete"],"expires_at":"`+
		time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+`"}`)
	expectStatus(t, a.withToken(token.Secret, http.MethodPost, third+"/approve", ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expect(t, alice.do(http.MethodPost, third+"/approve", `{"comment":"fine"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, path, ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodPost, third+"/approve", ""), http.StatusConflict, "REQUEST_DECIDED")
	if l := list(sam, "mine"); len(l) != 2 || l[0].Status != "approved" || l[0].AssetStatus != nil || l[0].AssetName != "web-01" {
		t.Errorf("after the deletion: %+v", l)
	}

	// A token asks like the user, but never for an erasure, and not for an
	// asset only a rule lets the user open.
	db := asset("db-01")
	tokenAsk := base + "/assets/" + db + "/deletion-requests"
	expectStatus(t, a.withToken(token.Secret, http.MethodPost, tokenAsk, `{"reason":"old","history":"erase"}`), http.StatusForbidden, "FORBIDDEN")
	expectStatus(t, a.withToken(token.Secret, http.MethodPost, tokenAsk, `{"reason":"old"}`), http.StatusCreated, "")

	// Alone to hold the right, alice approves her own request, and the
	// audit log says so.
	own := list(alice, "mine")[0]
	if own.MayDecide {
		t.Error("alice is not alone yet")
	}
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateUser(ctx, samUser.ID, iam.UserUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+db, `{"status":"disabled"}`), http.StatusOK, "")
	if l := list(alice, "to_review"); len(l) != 1 || !l[0].MayDecide {
		t.Fatalf("alone: %+v", l)
	}
	expect(t, alice.do(http.MethodPost, requests+"/"+own.Id.String()+"/approve", ""), http.StatusOK, "")
	recs, _, err := auditList(ctx, a, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(recs, "\n")
	for _, want := range []string{`"self_approved":true`, `"action":"deny"`, `"action":"cancel"`, `"requested_by_username":"sam"`} {
		if !strings.Contains(strings.ReplaceAll(all, `": `, `":`), want) {
			t.Errorf("audit without %s", want)
		}
	}
}
