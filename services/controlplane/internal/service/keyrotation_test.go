// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestKeyRotation covers the rotation of SSH keys (ADR-0085): a new
// Ed25519 key written as the pending version, handed only to a gateway
// that rotates keys, by ticket as by a module's claim.
func TestKeyRotation(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	aliceS := a.login("alice")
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
	lic := testLicense(t, a, "pro-active", alice.ID)
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: entitlements{lic}, Log: discard, Rotations: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}

	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"deploy","credential_type":"ssh_key"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	_, first, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(first, "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"private_key": string(pem.EncodeToMemory(block))})
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+account.String()+"/secret", string(body)), http.StatusNoContent, "")
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	rotations := base + "/accounts/" + account.String() + "/rotations"
	path := "orgs/" + acme.ID.String() + "/accounts/" + account.String()

	begin := func() string {
		t.Helper()
		rec := aliceS.do(http.MethodPost, rotations, `{}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	newKey := func(version int) ssh.Signer {
		t.Helper()
		signer, err := ssh.ParsePrivateKey([]byte(v.keys[version]))
		if err != nil {
			t.Fatalf("pending key of version %d: %v", version, err)
		}
		if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
			t.Fatalf("pending key of type %s", signer.PublicKey().Type())
		}
		return signer
	}
	latest := func() rotationJSON {
		t.Helper()
		rec := aliceS.do(http.MethodGet, rotations, "")
		expect(t, rec, http.StatusOK, "")
		return decode[struct {
			Items []rotationJSON `json:"items"`
		}](t, rec).Items[0]
	}

	// A gateway that rotates passwords only is refused the key: nothing
	// ran, the rotation fails and its key is destroyed.
	t1 := begin()
	newKey(2)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t1, EnforcesActions: true, Modes: true, Exec: true, Rotations: true}),
		http.StatusConflict, "GATEWAY_OUTDATED")
	if r := latest(); r.Status != inventory.RotationFailed || r.Reason != "gateway_outdated" || !v.destroyed[2] {
		t.Fatalf("refused: %+v, destroyed %v", r, v.destroyed)
	}

	// One that rotates keys gets the current key and the new one.
	t2 := begin()
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t2, EnforcesActions: true, Modes: true, Exec: true, Rotations: true, KeyRotations: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Mode != connect.ModeRotate || g.CredentialType != inventory.CredentialSSHKey || g.Rotation == nil ||
		g.Credential.Path != path || g.Credential.Version != 1 || g.Rotation.NewPassword.Path != path || g.Rotation.NewPassword.Version != 3 {
		t.Fatalf("grant: %+v (rotation %+v)", g, g.Rotation)
	}
	k3 := newKey(3)
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")
	if r := latest(); r.Status != inventory.RotationSucceeded {
		t.Fatalf("succeeded: %+v", r)
	}

	// A module's key rotation waits for a gateway that rotates keys.
	ask, _ := json.Marshal(moduleapi.RotationCreate{Account: account, User: alice.ID, Reference: "run-1"})
	rec = sa.do(http.MethodPost, "/rotations", string(ask))
	expect(t, rec, http.StatusCreated, "")
	r := decode[moduleapi.Rotation](t, rec)
	expect(t, gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true}), http.StatusNoContent, "")
	rec = gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Rotation == nil || g.Rotation.ID != r.ID || g.Rotation.NewPassword.Version != 4 {
		t.Fatalf("claimed: %+v", g)
	}
	if k4 := newKey(4); string(k4.PublicKey().Marshal()) == string(k3.PublicKey().Marshal()) {
		t.Fatal("the same key twice")
	}

	// A gateway that rotates passwords only reads past a full page of key
	// rotations to the password rotation behind them.
	for i := range 10 {
		rec := aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"k`+strconv.Itoa(i)+`","credential_type":"ssh_key"}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+id.String()+"/secret", string(body)), http.StatusNoContent, "")
		ask, _ := json.Marshal(moduleapi.RotationCreate{Account: id, User: alice.ID, Reference: "keys-" + strconv.Itoa(i)})
		expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	}
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	pw := decodeID(t, rec.Body.String())
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+pw.String()+"/secret", `{"password":"first password"}`), http.StatusNoContent, "")
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: pw, User: alice.ID, Reference: "password"})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	rec = gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.CredentialType != inventory.CredentialPassword || g.Username != "root" {
		t.Fatalf("claimed past the keys: %+v", g)
	}

	// No key in the audit trail.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, rc := range recs {
		for _, key := range v.keys {
			if strings.Contains(string(rc.Envelope), strings.Split(key, "\n")[1]) {
				t.Fatal("a private key in the audit trail")
			}
		}
	}
}
