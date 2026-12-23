// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

func sshPublicKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// A user registers SSH keys, signs in to the SSH gateway with them, with
// the second factor and the rules of a password, and sees in the terminal
// menu what they may open (ADR-0161).
func TestSSHKeys(t *testing.T) {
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
	if err := a.iam.AddMember(ctx, beta.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	// What bob may open: a shell on two assets of acme, one of them by
	// Telnet, and files only on a third.
	inv := inventory.New(a.db)
	al := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	folder := func(name, parent string) string {
		rec := al.do(http.MethodPost, base+"/nodes", `{"name":"`+name+`"`+parent+`}`)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String()).String()
	}
	prod := folder("Prod", `,"parent_id":"`+folder("Paris", "")+`"`)
	asset := func(name, protocols, actions string) {
		more := ""
		if name == "web-01" {
			more = `,"node_id":"` + prod + `","description":"Rack 3.\n  Ask <ops> ` + strings.Repeat("é", 400) + `"`
		}
		rec := al.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.1","platform":"unix","protocols":[`+protocols+`]`+more+`}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		expect(t, al.do(http.MethodPost, base+"/assets/"+id.String()+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
		expect(t, al.do(http.MethodPost, base+"/access-policies", `{"name":"`+name+`","effect":"allow","protocols":["ssh","telnet"],"actions":[`+actions+`],"subjects":{"users":["`+
			bob.ID.String()+`"]},"targets":{"assets":["`+id.String()+`"]}}`), http.StatusCreated, "")
	}
	asset("web-01", `{"name":"ssh","port":22},{"name":"telnet","port":23}`, `"connect"`)
	asset("switch-01", `{"name":"telnet","port":23}`, `"connect"`)
	asset("files-01", `{"name":"ssh","port":22}`, `"download"`)

	withMFA(a)
	a.auth.SetRequireUserMFA(false)
	const mine = "/api/v1/me/ssh-keys"
	a.srv.SSHPublicHost, a.srv.SSHPublicPort = "bastion.example.com", 2222
	b := a.login("bob")
	key, text := sshPublicKey(t)

	rec := b.do(http.MethodPost, mine, `{"public_key":"`+text+` bob@laptop"}`)
	expect(t, rec, http.StatusCreated, "")
	var created struct {
		ID          uuid.UUID `json:"id"`
		Name        string    `json:"name"`
		Fingerprint string    `json:"fingerprint"`
		PublicKey   string    `json:"public_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Name != "bob@laptop" || created.Fingerprint != ssh.FingerprintSHA256(key) || created.PublicKey != text {
		t.Fatalf("created: %+v", created)
	}
	expect(t, b.do(http.MethodPost, mine, `{"public_key":"`+text+`","name":"again"}`), http.StatusConflict, "DUPLICATE_SSH_KEY")
	expect(t, b.do(http.MethodPost, mine, `{"public_key":"-----BEGIN OPENSSH PRIVATE KEY-----","name":"x"}`), http.StatusBadRequest, "PRIVATE_KEY_GIVEN")
	expect(t, b.do(http.MethodPost, mine, `{"public_key":"ssh-dss AAAA","name":"x"}`), http.StatusBadRequest, "INVALID_SSH_KEY")
	_, other := sshPublicKey(t)
	expect(t, b.do(http.MethodPost, mine, `{"public_key":"`+other+`"}`), http.StatusBadRequest, "INVALID_NAME")
	// Not with an API token: a stolen token would make itself a way in.
	tok := newToken(t, b, `{"name":"x","preset":"full","expires_at":"`+time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+`"}`)
	expectStatus(t, a.withToken(tok.Secret, http.MethodPost, mine, `{"public_key":"`+other+`","name":"x"}`), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")

	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, MFA: a.srv.MFA, Connect: connect.New(a.db, inv), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		SSHKeys: a.srv.SSHKeys, Users: a.iam, Access: a.srv.Access,
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	const from = "192.0.2.10"
	ask := func(name string, k ssh.PublicKey) gatewayapi.SSHKeyRequest {
		return gatewayapi.SSHKeyRequest{Username: name, PublicKey: k.Marshal(), ClientAddress: from}
	}
	expect(t, gw.post("/ssh-key/check", ask("bob", key)), http.StatusNoContent, "")
	unknown, _ := sshPublicKey(t)
	for name, req := range map[string]gatewayapi.SSHKeyRequest{
		"another key": ask("bob", unknown), "another user": ask("carol", key), "nobody": ask("nobody", key),
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, gw.post("/ssh-key/check", req), http.StatusUnauthorized, "INVALID_CREDENTIALS")
			expect(t, gw.post("/ssh-key/login", req), http.StatusUnauthorized, "INVALID_CREDENTIALS")
		})
	}
	expect(t, gw.post("/ssh-key/login", gatewayapi.SSHKeyRequest{Username: "bob", PublicKey: key.Marshal(), ClientAddress: from, RelayID: uuid.NewString()}),
		http.StatusForbidden, "RELAY_REFUSED")

	rec = gw.post("/ssh-key/login", ask("BOB", key))
	expect(t, rec, http.StatusOK, "")
	s := decode[gatewayapi.SessionResponse](t, rec)
	if s.MFAState != "complete" || s.Username != "bob" {
		t.Fatalf("session: %+v", s)
	}
	rec = b.do(http.MethodGet, mine, "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"last_used_address":"192.0.2.10"`) || !strings.Contains(rec.Body.String(), `"host":"bastion.example.com","port":2222`) {
		t.Errorf("list: %s", rec.Body)
	}

	rec = gw.post("/targets", gatewayapi.TargetsRequest{Session: s.Session, ClientAddress: from})
	expect(t, rec, http.StatusOK, "")
	got := decode[gatewayapi.TargetsResponse](t, rec)
	want := []gatewayapi.TargetItem{
		{Org: "acme", OrgName: "Acme", Asset: "web-01", Address: "10.0.0.1", Account: "root", Protocol: "ssh", Platform: "unix",
			Folder: "Paris/Prod", Remarks: "Rack 3. Ask <ops> " + strings.Repeat("é", 281) + "…"},
		{Org: "acme", OrgName: "Acme", Asset: "switch-01", Address: "10.0.0.1", Account: "root", Protocol: "telnet", Platform: "unix"},
	}
	if len(got.Items) != 2 || got.Items[0] != want[0] || got.Items[1] != want[1] || got.Truncated {
		t.Fatalf("targets: %+v", got)
	}
	expect(t, gw.post("/session", gatewayapi.TargetsRequest{Session: s.Session, ClientAddress: from}), http.StatusNoContent, "")
	expect(t, gw.post("/targets", gatewayapi.TargetsRequest{Session: "bogus", ClientAddress: from}), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, gw.post("/targets", gatewayapi.TargetsRequest{Session: s.Session, ClientAddress: from, RelayID: uuid.NewString()}), http.StatusUnauthorized, "UNAUTHENTICATED")

	// With a second factor, the key alone opens nothing.
	rec = b.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	totpKey := decode[struct{ Secret string }](t, rec).Secret
	rec = b.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, totpKey, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	b.rotate(t, rec, decode[struct {
		Session struct {
			CSRF string `json:"csrf_token"`
		} `json:"session"`
	}](t, rec).Session.CSRF)
	rec = gw.post("/ssh-key/login", ask("bob", key))
	expect(t, rec, http.StatusOK, "")
	if s = decode[gatewayapi.SessionResponse](t, rec); s.MFAState != "verify" {
		t.Fatalf("with an app: %+v", s)
	}
	expect(t, gw.post("/targets", gatewayapi.TargetsRequest{Session: s.Session, ClientAddress: from}), http.StatusUnauthorized, "UNAUTHENTICATED")
	rec = gw.post("/mfa", gatewayapi.CodeRequest{Session: s.Session, Code: step(t, totpKey, 1), ClientAddress: from})
	expect(t, rec, http.StatusOK, "")
	s = decode[gatewayapi.SessionResponse](t, rec)
	expect(t, gw.post("/targets", gatewayapi.TargetsRequest{Session: s.Session, ClientAddress: from}), http.StatusOK, "")

	// Someone else's key cannot be removed; its owner's stops at once.
	c := a.login("carol")
	expect(t, c.do(http.MethodDelete, mine+"/"+created.ID.String(), ""), http.StatusNotFound, "")
	expect(t, b.do(http.MethodDelete, mine+"/"+created.ID.String(), ""), http.StatusNoContent, "")
	expect(t, gw.post("/ssh-key/check", ask("bob", key)), http.StatusUnauthorized, "INVALID_CREDENTIALS")

	// A new password and a disabled account end the keys.
	add := func() {
		t.Helper()
		if _, err := a.srv.SSHKeys.Add(ctx, carol, "k", text, from); err != nil {
			t.Fatal(err)
		}
		expect(t, gw.post("/ssh-key/check", ask("carol", key)), http.StatusNoContent, "")
	}
	add()
	if err := a.auth.SetPassword(ctx, carol, "another password of carol"); err != nil {
		t.Fatal(err)
	}
	expect(t, gw.post("/ssh-key/check", ask("carol", key)), http.StatusUnauthorized, "INVALID_CREDENTIALS")
	add()
	if _, err := a.iam.SetUserStatus(ctx, carol.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	expect(t, gw.post("/ssh-key/check", ask("carol", key)), http.StatusUnauthorized, "INVALID_CREDENTIALS")

	// The trail: keys added and removed, sign-ins with the key.
	recs, _, err := audit.List(ctx, a.db, store.SystemOrgID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var added, removed, in int
	for _, r := range recs {
		var e audit.Envelope
		if err := json.Unmarshal(r.Envelope, &e); err != nil {
			t.Fatal(err)
		}
		switch {
		case e.Schema == audit.AdminChange && e.Data["resource"] == "ssh_key" && e.Data["action"] == "create":
			added++
		case e.Schema == audit.AdminChange && e.Data["resource"] == "ssh_key" && e.Data["action"] == "delete":
			removed++
		case e.Schema == audit.LoginSucceeded && e.Data["method"] == "ssh_key" && e.Data["fingerprint"] == created.Fingerprint:
			in++
		}
	}
	if added != 3 || removed != 1 || in != 2 {
		t.Errorf("audit: %d added, %d removed, %d sign-ins", added, removed, in)
	}
}
