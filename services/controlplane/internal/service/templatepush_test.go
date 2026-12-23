// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
)

// TestPerAssetTemplates covers per-asset templates and password rules
// (ADR-0154): the entitlement, a template that holds no secret, the
// pushes queued when it is applied and made by a gateway, what is
// reported when one cannot be queued, and the rules every rotation of
// its accounts follows.
func TestPerAssetTemplates(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "otto", authz.RoleOrgOperator)
	aliceS, otto := a.login("alice"), a.login("otto")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &rotationVault{wrappingVault: wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}},
		passwords: map[int]string{}, keys: map[int]string{}, destroyed: map[int]bool{}}
	a.srv.Vault = v
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Secrets, conns.Permissions = v, v, a.authz
	a.srv.Connections = conns
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}

	rec := aliceS.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	asset := func(name string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"`+name+`.lan","platform":"linux","node_id":"`+prod.String()+
			`","protocols":[{"name":"ssh","port":22}]}`)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	account := func(asset uuid.UUID, body, password string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", body)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		if password != "" {
			expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+id.String()+"/secret", `{"password":"`+password+`"}`), http.StatusNoContent, "")
		}
		return id
	}
	// web-01 has root and ops, both privileged: the push goes through
	// root. web-02 has ops only. web-03 has no privileged account.
	web1, web2, web3 := asset("web-01"), asset("web-02"), asset("web-03")
	root1 := account(web1, `{"username":"root","credential_type":"password","privileged":true}`, "root password")
	account(web1, `{"username":"ops","credential_type":"password","privileged":true}`, "ops password")
	ops2 := account(web2, `{"username":"ops","credential_type":"password","privileged":true}`, "ops password")
	// Alice may connect to the folder's accounts; otto to none.
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"admins","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"nodes":["`+prod.String()+`"]}}`),
		http.StatusCreated, "")

	create := `{"username":"app","credential_type":"password","secret_strategy":"per_asset","password_rules":{"length":20,"exclude":"!#%+"}}`
	// Without Secrets Autopilot, no per-asset template; a shared one, yes.
	a.srv.License = licensing.New(a.db)
	expect(t, aliceS.do(http.MethodPost, base+"/account-templates", create), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	rec = aliceS.do(http.MethodPost, base+"/account-templates", `{"username":"nimda","credential_type":"password","password_rules":{"symbols":false}}`)
	expect(t, rec, http.StatusCreated, "")
	if !strings.Contains(rec.Body.String(), `"secret_strategy":"shared"`) || !strings.Contains(rec.Body.String(), `"symbols":false`) {
		t.Fatalf("shared template: %s", rec.Body)
	}
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)
	for _, bad := range []string{
		`{"username":"x","credential_type":"token","secret_strategy":"per_asset"}`,
		`{"username":"x","credential_type":"password","password_rules":{"length":12}}`,
		`{"username":"x","credential_type":"password","password_rules":{"exclude":"a"}}`,
		`{"username":"x","credential_type":"password","push_via":"two words"}`,
	} {
		expect(t, aliceS.do(http.MethodPost, base+"/account-templates", bad), http.StatusBadRequest, "")
	}
	rec = aliceS.do(http.MethodPost, base+"/account-templates", create)
	expect(t, rec, http.StatusCreated, "")
	tpl := decodeID(t, rec.Body.String())
	// It holds no secret, and stays a password or key template.
	expect(t, aliceS.do(http.MethodPut, base+"/account-templates/"+tpl.String()+"/secret", `{"password":"shared"}`), http.StatusConflict, "TEMPLATE_PER_ASSET")
	expect(t, aliceS.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"credential_type":"token"}`), http.StatusBadRequest, "")

	// Applied to the folder: three accounts, two pushes queued, one asset
	// with nothing to push through.
	type push struct {
		Status     string     `json:"status"`
		RotationID *uuid.UUID `json:"rotation_id"`
		Via        *uuid.UUID `json:"via_account_id"`
	}
	type item struct {
		AssetID   uuid.UUID `json:"asset_id"`
		AccountID uuid.UUID `json:"account_id"`
		Outcome   string    `json:"outcome"`
		Push      *push     `json:"push"`
	}
	apply := func(s *session) map[uuid.UUID]item {
		t.Helper()
		rec := s.do(http.MethodPost, base+"/account-templates/"+tpl.String()+"/apply", `{"nodes":["`+prod.String()+`"]}`)
		expect(t, rec, http.StatusOK, "")
		out := map[uuid.UUID]item{}
		for _, it := range decode[struct {
			Items []item `json:"items"`
		}](t, rec).Items {
			out[it.AssetID] = it
		}
		return out
	}
	got := apply(aliceS)
	for _, x := range []struct {
		asset uuid.UUID
		push  string
		via   uuid.UUID
	}{{web1, "queued", root1}, {web2, "queued", ops2}, {web3, "no_privileged_account", uuid.Nil}} {
		it := got[x.asset]
		if it.Outcome != inventory.ApplyCreated || it.Push == nil || it.Push.Status != x.push ||
			(x.via != uuid.Nil && (it.Push.Via == nil || *it.Push.Via != x.via || it.Push.RotationID == nil)) {
			t.Fatalf("apply on %s: %+v (push %+v)", x.asset, it, it.Push)
		}
	}
	acct, err := inv.GetAccount(ctx, acme.ID, got[web1].AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if acct.HasSecret || acct.SecretFromTemplate || acct.TemplateID != tpl {
		t.Fatalf("account made from a per-asset template: %+v", acct)
	}
	// The passwords written follow the template's rules.
	secretOf := func(account uuid.UUID) string {
		t.Helper()
		v.recordingVault.mu.Lock()
		defer v.recordingVault.mu.Unlock()
		pw, _ := v.data["orgs/"+acme.ID.String()+"/accounts/"+account.String()]["password"].(string)
		return pw
	}
	for _, x := range []uuid.UUID{web1, web2} {
		if pw := secretOf(got[x].AccountID); len(pw) != 20 || strings.ContainsAny(pw, "!#%+") {
			t.Fatalf("password %q breaks the rules", pw)
		}
	}

	// A gateway that pushes claims one: it signs in as the privileged
	// account and creates app.
	rec = gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true, AccountPush: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Rotation == nil || g.Rotation.Push == nil || !g.Rotation.Push.Create || g.Rotation.Push.Username != "app" ||
		(g.Username != "root" && g.Username != "ops") {
		t.Fatalf("claimed: %+v", g)
	}
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")
	pushed := g.Rotation.Push.AccountID
	if acct, err := inv.GetAccount(ctx, acme.ID, pushed); err != nil || !acct.HasSecret || acct.SecretFromTemplate {
		t.Fatalf("after the push: %+v %v", acct, err)
	}

	// Applied again: the account pushed is left alone, the one still
	// queued is reported in progress, and web-03, with a privileged
	// account now, gets its push.
	account(web3, `{"username":"root","credential_type":"password","privileged":true}`, "root password")
	for asset, it := range apply(aliceS) {
		switch {
		case it.AccountID == pushed:
			if it.Outcome != inventory.ApplyAlready || it.Push != nil {
				t.Fatalf("pushed account applied again: %+v", it)
			}
		case asset == web3:
			if it.Push == nil || it.Push.Status != "queued" {
				t.Fatalf("web-03 applied again: %+v", it.Push)
			}
		default:
			if it.Push == nil || it.Push.Status != "rotation_in_progress" {
				t.Fatalf("queued account applied again: %+v", it.Push)
			}
		}
	}

	// Otto applies it: the accounts exist, but the access decision does
	// not let him connect to root, so nothing is pushed.
	web4 := asset("web-04")
	account(web4, `{"username":"root","credential_type":"password","privileged":true}`, "root password")
	if it := apply(otto)[web4]; it.Outcome != inventory.ApplyCreated || it.Push == nil || it.Push.Status != "access_denied" {
		t.Fatalf("applied by otto: %+v", it)
	}

	// Without the license, the accounts still come, without a push.
	a.srv.License = licensing.New(a.db)
	web5 := asset("web-05")
	account(web5, `{"username":"root","credential_type":"password","privileged":true}`, "root password")
	if it := apply(aliceS)[web5]; it.Push == nil || it.Push.Status != "not_entitled" {
		t.Fatalf("applied without the license: %+v", it)
	}
	// Back to shared is allowed without the license; per-asset again is not.
	expect(t, aliceS.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"secret_strategy":"shared"}`), http.StatusOK, "")
	expect(t, aliceS.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"secret_strategy":"per_asset"}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)
	// Once it has a secret, it cannot become per-asset.
	expect(t, aliceS.do(http.MethodPut, base+"/account-templates/"+tpl.String()+"/secret", `{"password":"shared"}`), http.StatusNoContent, "")
	expect(t, aliceS.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"secret_strategy":"per_asset"}`), http.StatusConflict, "ACCOUNT_HAS_SECRET")

	// A manual rotation of an account made from the template follows its
	// rules.
	rec = aliceS.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"password_rules":{"length":32,"symbols":false}}`)
	expect(t, rec, http.StatusOK, "")
	expect(t, aliceS.do(http.MethodPost, base+"/accounts/"+pushed.String()+"/rotations", `{}`), http.StatusCreated, "")
	if pw := secretOf(pushed); len(pw) != 32 || strings.ContainsAny(pw, inventory.GeneratorSymbols) {
		t.Fatalf("rotated password %q breaks the rules", pw)
	}

	// A service account (ADR-0153) is the one a push goes through before
	// root, and is never made from a template of its name.
	web6 := asset("web-06")
	account(web6, `{"username":"root","credential_type":"password","privileged":true}`, "root password")
	svc := account(web6, `{"username":"svc","credential_type":"password","privileged":true,"service_account":true}`, "svc password")
	rec = aliceS.do(http.MethodPost, base+"/account-templates", `{"username":"deploy","credential_type":"password","secret_strategy":"per_asset"}`)
	expect(t, rec, http.StatusCreated, "")
	deploy := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/account-templates/"+deploy.String()+"/apply", `{"assets":["`+web6.String()+`"]}`)
	expect(t, rec, http.StatusOK, "")
	if it := decode[struct {
		Items []item `json:"items"`
	}](t, rec).Items; len(it) != 1 || it[0].Push == nil || it[0].Push.Status != "queued" || it[0].Push.Via == nil || *it[0].Push.Via != svc {
		t.Fatalf("push through the service account: %+v", it)
	}
	rec = aliceS.do(http.MethodPost, base+"/account-templates", `{"username":"svc","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	named := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/account-templates/"+named.String()+"/apply", `{"assets":["`+web6.String()+`"]}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"outcome":"conflict"`) {
		t.Fatalf("service account taken by a template: %s", rec.Body)
	}
}

func TestGeneratePasswordWith(t *testing.T) {
	for _, r := range []inventory.PasswordRules{{}, {Length: 16}, {Length: 64, NoSymbols: true}, {Exclude: "!#%+-.:=@"}, {Exclude: inventory.GeneratorSymbols}} {
		for range 50 {
			pw, err := inventory.GeneratePasswordWith(r)
			if err != nil {
				t.Fatal(err)
			}
			want := r.Length
			if want == 0 {
				want = inventory.DefaultPasswordLength
			}
			if len(pw) != want || !strings.ContainsAny(pw, "abcdefghijkmnopqrstuvwxyz") || !strings.ContainsAny(pw, "ABCDEFGHJKLMNPQRSTUVWXYZ") ||
				!strings.ContainsAny(pw, "23456789") {
				t.Fatalf("%+v: %q", r, pw)
			}
			allowed := "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
			if !r.NoSymbols {
				for _, c := range inventory.GeneratorSymbols {
					if !strings.ContainsRune(r.Exclude, c) {
						allowed += string(c)
					}
				}
			}
			if strings.Trim(pw, allowed) != "" {
				t.Fatalf("%+v: %q holds characters left out", r, pw)
			}
			if r.Exclude == "!#%+-.:=@" && !strings.Contains(pw, "_") {
				t.Fatalf("%+v: %q lacks the one symbol left", r, pw)
			}
		}
	}
	for _, r := range []inventory.PasswordRules{{Length: 15}, {Length: 65}, {Exclude: "a"}} {
		if _, err := inventory.GeneratePasswordWith(r); err == nil {
			t.Fatalf("%+v accepted", r)
		}
	}
}
