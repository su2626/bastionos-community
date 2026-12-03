// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

func TestAccessPolicyEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	bea := a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, audrey, bobS, beaS := a.login("alice"), a.login("audrey"), a.login("bob"), a.login("bea")
	base := "/api/v1/orgs/" + acme.ID.String()
	policies := base + "/access-policies"

	// Inventory: prod/web/web-01 with root and deploy; db-01 outside.
	rec := alice.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/nodes", `{"name":"web","parent_id":"`+prod.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	web := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","node_id":"`+web.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"db-01","address":"10.0.0.2","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	db01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+db01.String()+"/accounts", `{"username":"postgres","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	ops, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, ops.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}

	simulate := func(user, account, extra string) (string, string) {
		t.Helper()
		rec := audrey.do(http.MethodPost, base+"/access-simulation",
			`{"user_id":"`+user+`","account_id":"`+account+`","protocol":"ssh"`+extra+`}`)
		expect(t, rec, http.StatusOK, "")
		var d struct{ Decision, Reason string }
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		return d.Decision, d.Reason
	}
	if d, r := simulate(bob.ID.String(), root.String(), ""); d != "deny" || r != "no_matching_policy" {
		t.Fatalf("before any policy: %s %s", d, r)
	}

	// The ops group may reach everything under prod, on weekdays, from
	// 10.0.0.0/8.
	allow := `{"name":"ops on prod","effect":"allow","subjects":{"groups":["` + ops.ID.String() + `"]},
		"targets":{"nodes":["` + prod.String() + `"]},"protocols":["ssh"],"source_cidrs":["10.0.0.0/8"],
		"time_zone":"Europe/Paris","schedule":[{"days":["mon","tue","wed","thu","fri"],"start":"08:00","end":"20:00"}]}`
	expect(t, bobS.do(http.MethodPost, policies, allow), http.StatusForbidden, "FORBIDDEN")
	expect(t, audrey.do(http.MethodPost, policies, allow), http.StatusForbidden, "FORBIDDEN")
	expect(t, beaS.do(http.MethodPost, policies, allow), http.StatusNotFound, "NOT_FOUND")
	rec = alice.do(http.MethodPost, policies, allow)
	expect(t, rec, http.StatusCreated, "")
	allowID := decodeID(t, rec.Body.String())
	if !strings.Contains(rec.Body.String(), `"days":["mon","tue","wed","thu","fri"],"end":"20:00","start":"08:00"`) {
		t.Errorf("stored schedule: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPost, policies, allow), http.StatusConflict, "POLICY_NAME_TAKEN")

	// References outside the organization, and malformed conditions.
	for _, bad := range []string{
		`{"name":"x","effect":"allow","subjects":{"users":["` + bea.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]}}`,
		`{"name":"x","effect":"allow","subjects":{"users":["` + bob.ID.String() + `"]},"targets":{}}`,
		`{"name":"x","effect":"allow","subjects":{"users":["` + bob.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]},"source_cidrs":["10.0.0.0"]}`,
		`{"name":"x","effect":"allow","subjects":{"users":["` + bob.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]},"time_zone":"Mars/Olympus"}`,
		`{"name":"x","effect":"allow","subjects":{"users":["` + bob.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]},"schedule":[{"days":["mon"],"start":"18:00","end":"08:00"}]}`,
	} {
		expect(t, alice.do(http.MethodPost, policies, bad), http.StatusBadRequest, "")
	}

	monday10 := `,"at":"2026-11-16T09:30:00Z"` // 10:30 in Paris
	if d, r := simulate(bob.ID.String(), root.String(), monday10+`,"source_ip":"10.1.2.3"`); d != "allow" || r != "allowed" {
		t.Fatalf("bob on root: %s %s", d, r)
	}
	for name, c := range map[string][2]string{
		"sunday":           {root.String(), `,"at":"2026-11-15T09:30:00Z","source_ip":"10.1.2.3"`},
		"outside network":  {root.String(), monday10 + `,"source_ip":"192.168.1.1"`},
		"unknown address":  {root.String(), monday10},
		"outside the node": {pg.String(), monday10 + `,"source_ip":"10.1.2.3"`},
	} {
		if d, _ := simulate(bob.ID.String(), c[0], c[1]); d != "deny" {
			t.Errorf("%s: %s", name, d)
		}
	}
	if d, r := simulate(carol.ID.String(), root.String(), monday10+`,"source_ip":"10.1.2.3"`); d != "deny" || r != "no_matching_policy" {
		t.Errorf("carol is not in ops: %s %s", d, r)
	}
	if d, r := simulate(bea.ID.String(), root.String(), monday10); d != "deny" || r != "not_member" {
		t.Errorf("bea: %s %s", d, r)
	}

	// A deny on the account wins, and names itself.
	rec = alice.do(http.MethodPost, policies, `{"name":"no root for bob","effect":"deny","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+root.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	denyID := decodeID(t, rec.Body.String())
	rec = audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+root.String()+`","protocol":"ssh"`+monday10+`,"source_ip":"10.1.2.3"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"decision":"deny"`) || !strings.Contains(rec.Body.String(), denyID.String()) || strings.Contains(rec.Body.String(), allowID.String()) {
		t.Fatalf("deny: %s", rec.Body)
	}
	// A deny of uploads only takes uploads away from an allow that grants
	// them, and leaves the rest; actions are listed sorted.
	for _, bad := range []string{`["share"]`, `[]`} {
		expect(t, alice.do(http.MethodPost, policies, `{"name":"x","effect":"allow","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"nodes":["`+prod.String()+`"]},"actions":`+bad+`}`),
			http.StatusBadRequest, "")
	}
	rec = alice.do(http.MethodPost, policies, `{"name":"bob's files","effect":"allow","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+pg.String()+`"]},"actions":["upload","download","connect"]}`)
	expect(t, rec, http.StatusCreated, "")
	if !strings.Contains(rec.Body.String(), `"actions":["connect","download","upload"]`) {
		t.Fatalf("stored actions: %s", rec.Body)
	}
	filesID := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, policies, `{"name":"no uploads for bob","effect":"deny","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+pg.String()+`"]},"actions":["upload"]}`)
	expect(t, rec, http.StatusCreated, "")
	noUploadID := decodeID(t, rec.Body.String())
	rec = audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+pg.String()+`","protocol":"ssh"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"decision":"allow"`) || !strings.Contains(rec.Body.String(), `"actions":["connect","download"]`) ||
		!strings.Contains(rec.Body.String(), noUploadID.String()) || !strings.Contains(rec.Body.String(), filesID.String()) {
		t.Fatalf("partial deny: %s", rec.Body)
	}
	for _, id := range []uuid.UUID{filesID, noUploadID} {
		expect(t, alice.do(http.MethodDelete, policies+"/"+id.String(), ""), http.StatusNoContent, "")
	}
	// The default: an allow grants shells and commands only.
	rec = audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+root.String()+`","protocol":"ssh"`+monday10+`,"source_ip":"10.1.2.3"}`)
	if !strings.Contains(rec.Body.String(), `"actions":[]`) {
		t.Fatalf("denied decision actions: %s", rec.Body)
	}

	// Disabling the deny restores the allow.
	expect(t, alice.do(http.MethodPut, policies+"/"+denyID.String(), `{"name":"no root for bob","effect":"deny","status":"disabled","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+root.String()+`"]}}`), http.StatusOK, "")
	if d, _ := simulate(bob.ID.String(), root.String(), monday10+`,"source_ip":"10.1.2.3"`); d != "allow" {
		t.Fatalf("after disabling the deny: %s", d)
	}
	rec = audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+root.String()+`","protocol":"ssh"`+monday10+`,"source_ip":"10.1.2.3"}`)
	if !strings.Contains(rec.Body.String(), `"actions":["connect"]`) {
		t.Fatalf("default actions: %s", rec.Body)
	}
	// A disabled account denies before any policy.
	expect(t, alice.do(http.MethodPatch, base+"/accounts/"+root.String(), `{"status":"disabled"}`), http.StatusOK, "")
	if d, r := simulate(bob.ID.String(), root.String(), monday10+`,"source_ip":"10.1.2.3"`); d != "deny" || r != "account_disabled" {
		t.Fatalf("disabled account: %s %s", d, r)
	}
	rec = audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+pg.String()+`","protocol":"rdp"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"reason":"protocol_not_enabled"`) {
		t.Fatalf("rdp on a linux asset: %s", rec.Body)
	}
	expect(t, audrey.do(http.MethodPost, base+"/access-simulation", `{"user_id":"`+bob.ID.String()+`","account_id":"`+pg.String()+`","protocol":"ssh","source_ip":"nope"}`),
		http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, beaS.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/access-simulation", `{"user_id":"`+bea.ID.String()+`","account_id":"`+pg.String()+`","protocol":"ssh"}`),
		http.StatusNotFound, "NOT_FOUND")

	// Reading, listing, the node lock, deleting.
	expect(t, audrey.do(http.MethodGet, policies+"/"+allowID.String(), ""), http.StatusOK, "")
	expect(t, bobS.do(http.MethodGet, policies, ""), http.StatusForbidden, "FORBIDDEN")
	rec = audrey.do(http.MethodGet, policies+"?limit=1", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"next_cursor"`) {
		t.Errorf("page: %s", rec.Body)
	}
	rec = alice.do(http.MethodPost, base+"/nodes", `{"name":"empty"}`)
	expect(t, rec, http.StatusCreated, "")
	empty := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, policies, `{"name":"empty node","effect":"deny","subjects":{"users":["`+carol.ID.String()+`"]},"targets":{"nodes":["`+empty.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	emptyPolicy := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodDelete, base+"/nodes/"+empty.String(), ""), http.StatusConflict, "")
	expect(t, audrey.do(http.MethodDelete, policies+"/"+emptyPolicy.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodDelete, policies+"/"+emptyPolicy.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, base+"/nodes/"+empty.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, policies+"/"+emptyPolicy.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, beaS.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/access-policies/"+allowID.String(), ""), http.StatusNotFound, "NOT_FOUND")

	// Every change is audited.
	rec = audrey.do(http.MethodGet, base+"/audit-events?limit=200", "")
	expect(t, rec, http.StatusOK, "")
	for _, action := range []string{"create", "update", "delete"} {
		if !strings.Contains(rec.Body.String(), `"resource":"access_policy"`) || !strings.Contains(rec.Body.String(), `"action":"`+action+`"`) {
			t.Errorf("no access_policy %s event", action)
		}
	}
}
