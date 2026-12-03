// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestCommandPolicies covers command policies (EP-CMD-01): their API,
// permissions, validation, order and search, simulation, the policies a
// grant carries, and the records of the commands they decided.
func TestCommandPolicies(t *testing.T) {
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
	alice, eve, bobS, zed := a.login("alice"), a.login("eve"), a.login("bob"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()
	policies := base + "/command-policies"

	rec := alice.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","node_id":"`+prod.String()+`","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"lab-01","address":"10.0.0.2","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	lab01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+lab01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	labRoot := decodeID(t, rec.Body.String())
	ops, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, ops.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}

	create := func(body string) uuid.UUID {
		t.Helper()
		rec := alice.do(http.MethodPost, policies, body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	// Everyone, everywhere: no rm -rf / and no reboot.
	noRm := create(`{"name":"No rm -rf /","priority":100,"action":"deny","match":"regex","patterns":["\\brm\\s+-[a-z]*r[a-z]*f?\\s+/(\\s|$)"]}`)
	create(`{"name":"No reboot","priority":100,"action":"deny","match":"exact","patterns":["reboot","shutdown -r now"]}`)
	// The ops group may reboot servers under prod.
	opsReboot := create(`{"name":"Ops reboot prod","priority":10,"action":"allow","match":"exact","patterns":["reboot"],
		"subjects":{"groups":["` + ops.ID.String() + `"]},"targets":{"nodes":["` + prod.String() + `"]}}`)
	// sudo is flagged on SSH only.
	create(`{"name":"Sudo","priority":50,"action":"alert","match":"regex","patterns":["^sudo\\b"],"protocols":["ssh"]}`)
	// Not enabled yet: carol may not run curl.
	draft := create(`{"name":"Draft curl","priority":5,"action":"deny","match":"contains","patterns":["curl"],"status":"disabled",
		"subjects":{"users":["` + carol.ID.String() + `"]}}`)

	// Permissions and organizations.
	expect(t, bobS.do(http.MethodPost, policies, `{"name":"x","priority":1,"action":"deny","match":"exact","patterns":["x"]}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobS.do(http.MethodGet, policies, ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, eve.do(http.MethodGet, policies, ""), http.StatusOK, "")
	expect(t, eve.do(http.MethodDelete, policies+"/"+noRm.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, zed.do(http.MethodGet, policies, ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/command-policies/"+noRm.String(), ""), http.StatusNotFound, "")

	// Validation: the reason of a bad pattern is given.
	rec = alice.do(http.MethodPost, policies, `{"name":"bad","priority":1,"action":"deny","match":"regex","patterns":["(unclosed"]}`)
	expect(t, rec, http.StatusBadRequest, "VALIDATION_FAILED")
	if !strings.Contains(rec.Body.String(), "missing closing )") {
		t.Fatalf("bad regex: %s", rec.Body)
	}
	for _, body := range []string{
		`{"name":"bad","priority":0,"action":"deny","match":"exact","patterns":["x"]}`,
		`{"name":"bad","priority":1,"action":"block","match":"exact","patterns":["x"]}`,
		`{"name":"bad","priority":1,"action":"deny","match":"glob","patterns":["x"]}`,
		`{"name":"bad","priority":1,"action":"deny","match":"exact","patterns":[]}`,
		`{"name":"bad","priority":1,"action":"deny","match":"exact","patterns":["  "]}`,
		`{"name":"bad","priority":1,"action":"deny","match":"exact","patterns":["x"],"protocols":["SSH"]}`,
		`{"name":"bad","priority":1,"action":"deny","match":"exact","patterns":["x"],"subjects":{"users":["` + uuid.NewString() + `"]}}`,
	} {
		expect(t, alice.do(http.MethodPost, policies, body), http.StatusBadRequest, "")
	}
	expect(t, alice.do(http.MethodPost, policies, `{"name":"no reboot","priority":1,"action":"deny","match":"exact","patterns":["x"]}`),
		http.StatusConflict, "POLICY_NAME_TAKEN")

	// The list follows the order policies are tried in; search and pages.
	type policy struct {
		ID       uuid.UUID `json:"id"`
		Name     string    `json:"name"`
		Version  int       `json:"version"`
		Priority int       `json:"priority"`
	}
	type page struct {
		Items      []policy `json:"items"`
		NextCursor string   `json:"next_cursor"`
	}
	names := func(p page) string {
		var out []string
		for _, it := range p.Items {
			out = append(out, it.Name)
		}
		return strings.Join(out, ",")
	}
	rec = eve.do(http.MethodGet, policies+"?limit=3", "")
	expect(t, rec, http.StatusOK, "")
	first := decode[page](t, rec)
	if names(first) != "Draft curl,Ops reboot prod,Sudo" || first.NextCursor == "" {
		t.Fatalf("first page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, policies+"?limit=3&cursor="+first.NextCursor, "")
	expect(t, rec, http.StatusOK, "")
	if second := decode[page](t, rec); names(second) != "No reboot,No rm -rf /" || second.NextCursor != "" {
		t.Fatalf("second page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, policies+"?q=REBOOT", "")
	expect(t, rec, http.StatusOK, "")
	if p := decode[page](t, rec); names(p) != "Ops reboot prod,No reboot" {
		t.Fatalf("search: %s", rec.Body)
	}

	// Simulation.
	type match struct {
		Name    string `json:"name"`
		Action  string `json:"action"`
		Pattern string `json:"pattern"`
		Decides bool   `json:"decides"`
		Status  string `json:"status"`
	}
	simulate := func(body string) (string, []match) {
		t.Helper()
		rec := eve.do(http.MethodPost, base+"/command-simulation", body)
		expect(t, rec, http.StatusOK, "")
		var r struct {
			Decision string  `json:"decision"`
			Matches  []match `json:"matches"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r.Decision, r.Matches
	}
	user := func(u uuid.UUID, acc uuid.UUID) string {
		return `,"user_id":"` + u.String() + `","account_id":"` + acc.String() + `"`
	}
	cases := []struct {
		body, decision string
	}{
		{`{"command":"ls -l"}`, "none"},
		{`{"command":"cd /tmp && rm -rf / "}`, "deny"},
		{`{"command":"reboot"` + user(bob.ID, root) + `}`, "allow"},    // ops on prod
		{`{"command":"reboot"` + user(bob.ID, labRoot) + `}`, "deny"},  // lab is not under prod
		{`{"command":"reboot"` + user(carol.ID, root) + `}`, "deny"},   // not in ops
		{`{"command":"sudo -i"` + user(carol.ID, root) + `}`, "alert"}, // ssh by default
		{`{"command":"sudo -i","protocol":"mysql"}`, "none"},           // sudo is for ssh only
		{`{"command":"curl x"` + user(carol.ID, root) + `}`, "none"},   // the draft is disabled
		{`{"command":"select 1; reboot","protocol":"postgresql"` + user(carol.ID, root) + `}`, "deny"},
	}
	for _, c := range cases {
		if d, ms := simulate(c.body); d != c.decision {
			t.Errorf("simulate %s = %s %+v, want %s", c.body, d, ms, c.decision)
		}
	}
	d, ms := simulate(`{"command":"curl x","include_disabled":true` + user(carol.ID, root) + `}`)
	if d != "none" || len(ms) != 1 || ms[0].Name != "Draft curl" || ms[0].Decides || ms[0].Status != "disabled" || ms[0].Pattern != "curl" {
		t.Fatalf("draft: %s %+v", d, ms)
	}
	d, ms = simulate(`{"command":"sudo reboot"` + user(carol.ID, root) + `}`)
	if d != "alert" || len(ms) != 2 || !ms[0].Decides || ms[1].Name != "No reboot" || ms[1].Decides {
		t.Fatalf("all matches: %s %+v", d, ms)
	}
	expect(t, bobS.do(http.MethodPost, base+"/command-simulation", `{"command":"x"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, eve.do(http.MethodPost, base+"/command-simulation", `{"command":"x","account_id":"`+uuid.NewString()+`"}`), http.StatusNotFound, "")

	// A disabled group lends its denies, never its allows.
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateGroup(ctx, acme.ID, ops.ID, iam.GroupUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if d, _ := simulate(`{"command":"reboot"` + user(bob.ID, root) + `}`); d != "deny" {
		t.Fatalf("disabled group's allow applied: %s", d)
	}
	active := iam.StatusActive
	if _, err := a.iam.UpdateGroup(ctx, acme.ID, ops.ID, iam.GroupUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}

	// A policy whose named users all left applies to nobody, not to
	// every member.
	dave := a.user(acme.ID, "dave", "")
	davePolicy := create(`{"name":"Dave may halt","priority":1,"action":"allow","match":"exact","patterns":["halt"],"subjects":{"users":["` + dave.ID.String() + `"]}}`)
	noHalt := create(`{"name":"No halt","priority":500,"action":"deny","match":"exact","patterns":["halt"]}`)
	if d, _ := simulate(`{"command":"halt"` + user(dave.ID, root) + `}`); d != "allow" {
		t.Fatalf("dave: %s", d)
	}
	expect(t, alice.do(http.MethodDelete, base+"/members/"+dave.ID.String(), ""), http.StatusNoContent, "")
	for _, body := range []string{`{"command":"halt"` + user(carol.ID, root) + `}`, `{"command":"halt"}`} {
		if d, ms := simulate(body); d != "deny" || ms[0].Name != "No halt" {
			t.Fatalf("after dave left, %s: %s %+v", body, d, ms)
		}
	}
	rec = alice.do(http.MethodGet, policies+"/"+davePolicy.String(), "")
	expect(t, rec, http.StatusOK, "")
	var left struct {
		Everyone bool `json:"everyone"`
		Subjects struct {
			Users []uuid.UUID `json:"users"`
		} `json:"subjects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &left); err != nil || left.Everyone || len(left.Subjects.Users) != 0 {
		t.Fatalf("policy after dave left: %s", rec.Body)
	}
	for _, id := range []uuid.UUID{davePolicy, noHalt} {
		expect(t, alice.do(http.MethodDelete, policies+"/"+id.String(), ""), http.StatusNoContent, "")
	}

	// A change raises the version and is audited.
	rec = alice.do(http.MethodPut, policies+"/"+opsReboot.String(), `{"name":"Ops reboot prod","priority":10,"action":"allow","match":"exact",
		"patterns":["reboot","shutdown -r now"],"subjects":{"groups":["`+ops.ID.String()+`"]},"targets":{"nodes":["`+prod.String()+`"]}}`)
	expect(t, rec, http.StatusOK, "")
	if p := decode[policy](t, rec); p.Version != 2 {
		t.Fatalf("version: %s", rec.Body)
	}
	rec = alice.do(http.MethodPut, policies+"/"+opsReboot.String(), `{"name":"Ops reboot prod","priority":10,"action":"allow","match":"regex","patterns":["["]}`)
	expect(t, rec, http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, alice.do(http.MethodPut, policies+"/"+uuid.NewString(), `{"name":"x","priority":1,"action":"deny","match":"exact","patterns":["x"]}`),
		http.StatusNotFound, "")

	// A node named by a command policy is not deleted; nor an account.
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"x-01","address":"10.0.0.3","platform":"linux"}`), http.StatusCreated, "")
	rec = alice.do(http.MethodDelete, base+"/nodes/"+prod.String(), "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("node delete: %d", rec.Code)
	}
	target := create(`{"name":"Lab only","priority":200,"action":"alert","match":"contains","patterns":["vi"],"targets":{"accounts":["` + labRoot.String() + `"]}}`)
	expect(t, alice.do(http.MethodDelete, base+"/accounts/"+labRoot.String(), ""), http.StatusConflict, "ACCOUNT_IN_USE")
	expect(t, alice.do(http.MethodDelete, policies+"/"+target.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, policies+"/"+target.String(), ""), http.StatusNotFound, "")

	// The grant carries the policies that apply, in order; the gateway
	// reports what they decided.
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		EnforcesActions: true, ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"command_policies":[`) {
		t.Fatalf("grant: %s", rec.Body)
	}
	g := decode[gatewayapi.Grant](t, rec)
	var got []string
	for _, r := range g.CommandPolicies {
		got = append(got, r.Name)
	}
	if strings.Join(got, ",") != "Ops reboot prod,Sudo,No reboot,No rm -rf /" || g.CommandPolicies[0].Version != 2 {
		t.Fatalf("grant policies: %v", g.CommandPolicies)
	}
	set, err := cmdpolicy.Compile(g.CommandPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if v := set.Check("shutdown -r now", cmdpolicy.Shell); v.Action() != cmdpolicy.ActionAllow {
		t.Fatalf("gateway's verdict: %+v", v)
	}

	expect(t, gw.post("/connections/"+g.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	report := func(items ...gatewayapi.CommandItem) int {
		return gw.post("/connections/"+g.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: items}).Code
	}
	now := time.Now().UTC()
	rm := cmdpolicy.Rule{}
	for _, r := range g.CommandPolicies {
		if r.ID == noRm.String() {
			rm = r
		}
	}
	denied := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "terminal", Command: "rm -rf /", StartedAt: now,
		Policy: &gatewayapi.CommandPolicyRef{ID: noRm, Name: rm.Name, Version: rm.Version, Action: "deny"}}
	ended, status := now.Add(time.Second), 0
	for _, bad := range []func(i *gatewayapi.CommandItem){
		func(i *gatewayapi.CommandItem) { i.Policy.Action = "block" },
		func(i *gatewayapi.CommandItem) { i.Policy.Version = 0 },
		func(i *gatewayapi.CommandItem) { i.Policy.Name = "" },
		func(i *gatewayapi.CommandItem) { i.Policy.ID = uuid.Nil },
		func(i *gatewayapi.CommandItem) { i.Source, i.ExitStatus, i.EndedAt = "exec", &status, &ended }, // a refused command never ran
	} {
		it := denied
		p := *denied.Policy
		it.Policy = &p
		bad(&it)
		if code := report(it); code != http.StatusBadRequest {
			t.Fatalf("bad report accepted: %+v", it)
		}
	}
	if code := report(denied); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	// The policy may be deleted: the record keeps its name and version.
	expect(t, alice.do(http.MethodDelete, policies+"/"+noRm.String(), ""), http.StatusNoContent, "")
	rec = eve.do(http.MethodGet, base+"/connections/"+g.ID.String()+"/commands", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"policy":{"action":"deny","id":"`+noRm.String()+`","name":"No rm -rf /","version":1}`) {
		t.Fatalf("commands: %s", rec.Body)
	}
	_ = draft

	// Audit: changes, and the refused command as a failure.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var changes, refused int
	for _, r := range recs {
		var env struct {
			Schema  string         `json:"schema"`
			Outcome string         `json:"outcome"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		switch {
		case env.Schema == audit.AdminChange && env.Data["resource"] == "command_policy":
			changes++
		case env.Schema == connect.SessionCommand && env.Data["policy_action"] == "deny" && env.Outcome == "failure":
			refused++
		case env.Schema == connect.AccessDecision && env.Data["allowed"] == true:
			if cps, _ := env.Data["command_policies"].([]any); len(cps) != 4 {
				t.Fatalf("decision event: %+v", env.Data)
			}
		}
	}
	// 8 created, 1 updated, 4 deleted.
	if changes != 13 || refused != 1 {
		t.Fatalf("audit: %d changes, %d refused", changes, refused)
	}
}
