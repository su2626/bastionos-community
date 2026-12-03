// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestMaskingPolicies covers masking policies (ADR-0108): their API,
// permissions and validation, the policies a workbench grant carries, the
// refusal of database clients and of gateways that do not mask, and the
// inventory they keep from being deleted.
func TestMaskingPolicies(t *testing.T) {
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
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, eve, bobS, carolS, zed := a.login("alice"), a.login("eve"), a.login("bob"), a.login("carol"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()
	policies := base + "/masking-policies"

	rec := alice.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql","node_id":"`+prod.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	appRO := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"pg-lab","address":"10.0.0.6","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	lab := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+lab.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	labRO := decodeID(t, rec.Body.String())
	support, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "support"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, support.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}

	// Validation: the rule's problem is said.
	for _, c := range []struct{ body, detail string }{
		{`{"name":"x","priority":10,"columns":["*"],"method":"redact"}`, "would mask every column"},
		{`{"name":"x","priority":10,"columns":["card"],"method":"partial"}`, "keeps at least one character"},
		{`{"name":"x","priority":10,"columns":["card"],"method":"redact","keep_end":4}`, "only a partial mask"},
		{`{"name":"x","priority":0,"columns":["card"],"method":"redact"}`, ""},
		{`{"name":"x","priority":10,"columns":["card"],"method":"shuffle"}`, ""},
		{`{"name":"x","priority":10,"columns":["card"],"method":"redact","protocols":["redis"]}`, ""},
		{`{"name":"x","priority":10,"columns":[],"method":"redact"}`, ""},
	} {
		rec := alice.do(http.MethodPost, policies, c.body)
		expect(t, rec, http.StatusBadRequest, "")
		if !strings.Contains(rec.Body.String(), c.detail) {
			t.Errorf("%s: %s", c.body, rec.Body.String())
		}
	}

	create := func(body string) uuid.UUID {
		t.Helper()
		rec := alice.do(http.MethodPost, policies, body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	// The support group sees cards masked on the databases under prod.
	cards := create(`{"name":"Cards","priority":10,"columns":["card_number","*iban*","card_number"],"method":"partial","keep_end":4,
		"subjects":{"groups":["` + support.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]}}`)
	expect(t, alice.do(http.MethodPost, policies, `{"name":"cards","priority":10,"columns":["x"],"method":"redact"}`), http.StatusConflict, "POLICY_NAME_TAKEN")
	rec = alice.do(http.MethodGet, policies+"/"+cards.String(), "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, `"columns":["card_number","*iban*"]`) || !strings.Contains(body, `"keep_end":4`) ||
		!strings.Contains(body, `"everyone":false`) {
		t.Fatalf("policy: %s", body)
	}
	// Readers read, only administrators write; another organization sees nothing.
	expect(t, eve.do(http.MethodGet, policies, ""), http.StatusOK, "")
	expect(t, eve.do(http.MethodPost, policies, `{"name":"y","priority":10,"columns":["y"],"method":"redact"}`), http.StatusForbidden, "")
	expect(t, bobS.do(http.MethodGet, policies, ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, policies, ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/masking-policies/"+cards.String(), ""), http.StatusNotFound, "")

	// Gateway side.
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	for _, acc := range []uuid.UUID{appRO, labRO} {
		if _, err := inv.SetSecret(ctx, v, acme.ID, acc, inventory.Secret{Password: "database password"}); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`","`+carol.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`","`+lab.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return dbGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	type ticket struct {
		Ticket string `json:"ticket"`
	}
	workbench := func(s *session, asset string, masks bool) *httptest.ResponseRecorder {
		t.Helper()
		name := map[*session]string{bobS: "bob", carolS: "carol"}[s]
		rec := s.do(http.MethodPost, base+"/terminal-tickets", `{"account":"app_ro","asset":"`+asset+`","mode":"sql"}`)
		expect(t, rec, http.StatusCreated, "")
		tk := decode[ticket](t, rec)
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: tk.Ticket, User: name + "#app_ro@" + asset,
			Protocol: "postgresql", ClientAddress: "127.0.0.1", Masks: masks})
	}

	// bob, of the support group, on pg-prod: masked in the workbench.
	rec = workbench(bobS, "pg-prod", true)
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if len(g.MaskingPolicies) != 1 || g.MaskingPolicies[0].ID != cards.String() || g.MaskingPolicies[0].Method != "partial" ||
		g.MaskingPolicies[0].KeepEnd != 4 || g.MaskingPolicies[0].Version != 1 || len(g.MaskingPolicies[0].Columns) != 2 {
		t.Fatalf("grant: %+v", g.MaskingPolicies)
	}
	envelopes := func(part string) int {
		t.Helper()
		var n int
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id = $1 AND strpos(convert_from(envelope, 'UTF8'), $2) > 0`,
				acme.ID, part).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if envelopes(`"masking_policies":["`+cards.String()+`@1"]`) != 1 {
		t.Fatal("the decision does not record the masking policies")
	}
	// A gateway that does not mask is not given the connection.
	expect(t, workbench(bobS, "pg-prod", false), http.StatusConflict, gatewayapi.CodeGatewayOutdated)
	// Not on pg-lab, not for carol: nothing to mask, any gateway.
	if g := decode[gatewayapi.Grant](t, workbench(bobS, "pg-lab", false)); len(g.MaskingPolicies) != 0 {
		t.Fatalf("lab grant: %+v", g.MaskingPolicies)
	}
	if g := decode[gatewayapi.Grant](t, workbench(carolS, "pg-prod", false)); len(g.MaskingPolicies) != 0 {
		t.Fatalf("carol grant: %+v", g.MaskingPolicies)
	}

	// A database client sees results unmasked: bob gets no token for
	// pg-prod, and one issued before the policy opens nothing.
	expect(t, bobS.do(http.MethodPost, base+"/database-tokens", `{"account":"app_ro","asset":"pg-prod"}`), http.StatusForbidden, "MASKED_WORKBENCH_ONLY")
	rec = bobS.do(http.MethodPost, base+"/database-tokens", `{"account":"app_ro","asset":"pg-lab"}`)
	expect(t, rec, http.StatusCreated, "")
	type dbToken struct {
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}
	tk := decode[dbToken](t, rec)
	native := func() *httptest.ResponseRecorder {
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: tk.Token, User: tk.UserName, Protocol: "postgresql", ClientAddress: "127.0.0.1", Masks: true})
	}
	expect(t, native(), http.StatusOK, "")
	// Every account now; a disabled group still masks.
	everywhere := create(`{"name":"E-mails","priority":20,"columns":["email"],"method":"email","subjects":{"groups":["` + support.ID.String() + `"]}}`)
	expect(t, native(), http.StatusForbidden, "")
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateGroup(ctx, acme.ID, support.ID, iam.GroupUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	expect(t, native(), http.StatusForbidden, "")
	if g := decode[gatewayapi.Grant](t, workbench(bobS, "pg-lab", true)); len(g.MaskingPolicies) != 1 || g.MaskingPolicies[0].ID != everywhere.String() {
		t.Fatalf("lab grant: %+v", g.MaskingPolicies)
	}
	// Disabled, the policy masks nothing; the others still apply, in order.
	rec = alice.do(http.MethodPut, policies+"/"+everywhere.String(), `{"name":"E-mails","priority":5,"status":"disabled","columns":["email","mail_*"],"method":"email"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"version":2`) || !strings.Contains(rec.Body.String(), `"everyone":true`) {
		t.Fatalf("replaced: %s", rec.Body.String())
	}
	expect(t, native(), http.StatusOK, "")
	rec = alice.do(http.MethodGet, policies+"?q=MAIL", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, "E-mails") || strings.Contains(body, "Cards") {
		t.Fatalf("search: %s", body)
	}

	// What a policy names is never deleted.
	expect(t, alice.do(http.MethodDelete, base+"/nodes/"+prod.String(), ""), http.StatusConflict, "")
	expect(t, alice.do(http.MethodDelete, policies+"/"+cards.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, policies+"/"+cards.String(), ""), http.StatusNotFound, "")
	if n := envelopes(`"resource":"masking_policy"`); n != 4 {
		t.Fatalf("%d changes audited", n)
	}
}
