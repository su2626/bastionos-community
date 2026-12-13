// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// fakeIssuer stands for the PKI role (openbao.Client.WrapCertificate).
// It also keeps the authority of each database (ADR-0091).
type fakeIssuer struct {
	mu      sync.Mutex
	down    bool
	cns     []string
	orgs    []string
	issuers map[string]openbao.Authority
	deleted []string
}

func (f *fakeIssuer) WrapCertificate(_ context.Context, issuer, cn, org string, ttl time.Duration) (openbao.WrappedCertificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return openbao.WrappedCertificate{}, errors.New("openbao issue: 503")
	}
	if _, ok := f.issuers[issuer]; !ok {
		return openbao.WrappedCertificate{}, openbao.ErrNoIssuer
	}
	f.cns = append(f.cns, cn)
	f.orgs = append(f.orgs, org)
	return openbao.WrappedCertificate{Token: "s.cert", Mount: openbao.DefaultPKIMount, Issuer: issuer, Role: openbao.DefaultPKIRole, CommonName: cn, Organization: org,
		Expires: time.Now().Add(ttl)}, nil
}

func (f *fakeIssuer) Issuer(_ context.Context, name string) (openbao.Authority, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return openbao.Authority{}, errors.New("openbao pki: 503")
	}
	a, ok := f.issuers[name]
	if !ok {
		return openbao.Authority{}, openbao.ErrNoIssuer
	}
	return a, nil
}

func (f *fakeIssuer) EnsureIssuer(ctx context.Context, name, cn string) (openbao.Authority, bool, error) {
	if a, err := f.Issuer(ctx, name); !errors.Is(err, openbao.ErrNoIssuer) {
		return a, false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a := fakeAuthority(name, cn)
	f.issuers[name] = a
	return a, true, nil
}

// fakeAuthority is an authority named name, its fingerprint derived from
// name and cn.
func fakeAuthority(name, cn string) openbao.Authority {
	sum := sha256.Sum256([]byte(name + "\n" + cn))
	return openbao.Authority{Certificate: "-----BEGIN CERTIFICATE-----\n" + cn + "\n-----END CERTIFICATE-----\n", SHA256: hex.EncodeToString(sum[:]), NotAfter: time.Now().Add(time.Hour)}
}

func (f *fakeIssuer) DeleteIssuer(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("openbao pki: 503")
	}
	delete(f.issuers, name)
	f.deleted = append(f.deleted, name)
	return nil
}

// TestCertificateAccounts covers accounts of credential type certificate
// (ADR-0090): the database gateway gets a wrapped client certificate for
// the account's user name, issued per connection, and only for the
// protocols whose servers accept one.
func TestCertificateAccounts(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice, bobC := a.login("alice"), a.login("bob")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_cert","credential_type":"certificate"}`)
	expect(t, rec, http.StatusCreated, "")
	appCert := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"certificate"}`)
	expect(t, rec, http.StatusCreated, "")
	rootCert := decodeID(t, rec.Body.String())

	// A reusable account cannot be one: a certificate is not shared.
	expect(t, alice.do(http.MethodPost, base+"/account-templates", `{"name":"certs","username":"app","credential_type":"certificate"}`),
		http.StatusBadRequest, "")

	// Its secret can only add a password.
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, appCert, inventory.Secret{Token: "not for a certificate account"}); err == nil {
		t.Fatal("a token was stored on a certificate account")
	}

	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql","ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`","`+web01.String()+`"]}}`),
		http.StatusCreated, "")

	issuer := &fakeIssuer{issuers: map[string]openbao.Authority{
		openbao.AssetIssuer(pg.String()): {}, openbao.AssetIssuer(web01.String()): {}}}
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return dbGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	rec = bobC.do(http.MethodPost, base+"/database-tokens", `{"account":"app_cert","asset":"pg-prod"}`)
	expect(t, rec, http.StatusCreated, "")
	tk := decode[struct {
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}](t, rec)
	open := func(certificates bool) *httptest.ResponseRecorder {
		t.Helper()
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: tk.Token, User: tk.UserName, Protocol: "postgresql",
			ClientAddress: "192.0.2.20", ClientCertificates: certificates})
	}

	// Without the PKI: refused, never connected without the certificate.
	expect(t, open(true), http.StatusServiceUnavailable, "UNAVAILABLE")
	conns.Certificates = issuer
	// A gateway that does not present certificates is refused.
	expect(t, open(false), http.StatusConflict, "GATEWAY_OUTDATED")
	// OpenBao does not answer: refused.
	issuer.down = true
	expect(t, open(true), http.StatusServiceUnavailable, "UNAVAILABLE")
	issuer.down = false

	rec = open(true)
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.CredentialType != inventory.CredentialCertificate || g.ClientCertificate == nil || g.ClientCertificate.CommonName != "app_cert" ||
		g.ClientCertificate.Issuer != openbao.AssetIssuer(pg.String()) || g.AssetID != pg ||
		g.ClientCertificate.Token != "s.cert" || g.Credential.Token != "" || g.Username != "app_cert" {
		t.Fatalf("grant: %+v", g)
	}
	// With a password too, both come.
	if _, err := inv.SetSecret(ctx, v, acme.ID, appCert, inventory.Secret{Password: "also a password"}); err != nil {
		t.Fatal(err)
	}
	rec = open(true)
	expect(t, rec, http.StatusOK, "")
	g = decode[gatewayapi.Grant](t, rec)
	if g.ClientCertificate == nil || g.Credential.Token == "" {
		t.Fatalf("grant with a password: %+v", g)
	}
	// Issued for the account's organization, which servers check (PT-07).
	if len(issuer.cns) != 2 || issuer.cns[0] != "app_cert" || issuer.cns[1] != "app_cert" ||
		issuer.orgs[0] != acme.ID.String() || issuer.orgs[1] != acme.ID.String() || g.ClientCertificate.Organization != acme.ID.String() {
		t.Fatalf("issued for %v of %v", issuer.cns, issuer.orgs)
	}

	// ADR-0091: without the database's authority, refused with the reason.
	issuer.mu.Lock()
	delete(issuer.issuers, openbao.AssetIssuer(pg.String()))
	issuer.mu.Unlock()
	expect(t, open(true), http.StatusForbidden, "")
	if len(issuer.cns) != 2 {
		t.Fatalf("issued without an authority: %v", issuer.cns)
	}
	var denied *connect.DeniedError
	_, err = conns.Authorize(ctx, connect.Request{User: bob, Org: acme.ID, Account: appCert, Protocol: "postgresql", Gateway: dbGateway,
		EnforcesActions: true, ClientCertificates: true})
	if !errors.As(err, &denied) || denied.Reason != connect.ReasonNoAuthority {
		t.Fatalf("without an authority: %v", err)
	}

	// On SSH, a certificate account is signed by the organization's SSH
	// authority (ADR-0120), never by the database PKI: a gateway that does
	// not announce SSH certificates is refused, and without the SSH
	// authority's issuer the credential is unavailable.
	_, err = conns.Authorize(ctx, connect.Request{User: bob, Org: acme.ID, Account: rootCert, Protocol: "ssh", Gateway: sshGateway,
		EnforcesActions: true, ClientCertificates: true})
	if !errors.Is(err, connect.ErrGatewayOutdated) {
		t.Fatalf("ssh, gateway without SSH certificates: %v", err)
	}
	_, err = conns.Authorize(ctx, connect.Request{User: bob, Org: acme.ID, Account: rootCert, Protocol: "ssh", Gateway: sshGateway,
		EnforcesActions: true, SSHCertificates: true})
	if !errors.Is(err, connect.ErrUnavailable) {
		t.Fatalf("ssh, no SSH authority issuer: %v", err)
	}
	if len(issuer.cns) != 2 {
		t.Fatalf("issued for ssh: %v", issuer.cns)
	}

	// The authority's own operations are tested in TestDatabaseAuthorities.
}

// TestDatabaseAuthorities covers the authority of each database
// (ADR-0091): set up from the asset, read by who reads the asset, removed
// by its writers or with the asset, never another organization's.
func TestDatabaseAuthorities(t *testing.T) {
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
	a.user(acme.ID, "carol", authz.RoleOrgAuditor)
	a.user(beta.ID, "eve", authz.RoleOrgAdmin)
	alice, carol, eve := a.login("alice"), a.login("carol"), a.login("eve")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	ca := base + "/assets/" + pg.String() + "/client-ca"

	// Without OpenBao's PKI: unavailable.
	expect(t, alice.do(http.MethodPost, ca, ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	issuer := &fakeIssuer{issuers: map[string]openbao.Authority{}}
	a.srv.DatabaseCAs = issuer

	expect(t, alice.do(http.MethodGet, ca, ""), http.StatusNotFound, "NOT_FOUND")
	// Only the asset's writers set it up, and only for a database.
	expect(t, carol.do(http.MethodPost, ca, ""), http.StatusForbidden, "")
	expect(t, alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/client-ca", ""), http.StatusConflict, "CERTIFICATES_UNSUPPORTED")
	type authority struct {
		Certificate string `json:"certificate"`
		SHA256      string `json:"sha256"`
		Created     *bool  `json:"created"`
	}
	rec = alice.do(http.MethodPost, ca, "")
	expect(t, rec, http.StatusOK, "")
	first := decode[authority](t, rec)
	if first.Created == nil || !*first.Created || len(first.SHA256) != 64 || first.Certificate == "" {
		t.Fatalf("set up: %+v", first)
	}
	rec = alice.do(http.MethodPost, ca, "")
	expect(t, rec, http.StatusOK, "")
	if again := decode[authority](t, rec); again.Created == nil || *again.Created || again.SHA256 != first.SHA256 {
		t.Fatalf("again: %+v", again)
	}
	rec = carol.do(http.MethodGet, ca, "")
	expect(t, rec, http.StatusOK, "")
	if got := decode[authority](t, rec); got.Created != nil || got.SHA256 != first.SHA256 {
		t.Fatalf("read: %+v", got)
	}
	audits := a.auditEvents(carol, acme.ID)
	if e := audits.find(audit.AdminChange, "asset", "create_client_ca"); e == nil || e.Data["sha256"] != first.SHA256 {
		t.Fatalf("not audited: %+v", e)
	}

	// Another organization: as if there were no such asset.
	for _, path := range []string{ca, "/api/v1/orgs/" + beta.ID.String() + "/assets/" + pg.String() + "/client-ca"} {
		for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			if rec := eve.do(m, path, ""); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s by another organization: %d", m, path, rec.Code)
			}
		}
	}
	if len(issuer.issuers) != 1 || len(issuer.deleted) != 0 {
		t.Fatalf("another organization changed authorities: %v %v", issuer.issuers, issuer.deleted)
	}

	// OpenBao down: unavailable, nothing recorded.
	issuer.down = true
	expect(t, alice.do(http.MethodDelete, ca, ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	issuer.down = false
	expect(t, carol.do(http.MethodDelete, ca, ""), http.StatusForbidden, "")
	expect(t, alice.do(http.MethodDelete, ca, ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, ca, ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, ca, ""), http.StatusNotFound, "NOT_FOUND")
	audits = a.auditEvents(carol, acme.ID)
	var removals int
	for _, it := range audits.Items {
		if it.Envelope.Data["resource"] == "asset" && it.Envelope.Data["action"] == "delete_client_ca" {
			removals++
		}
	}
	if removals != 1 {
		t.Fatalf("%d removals audited", removals)
	}
	// The second removal still removes the key, which a failed removal may
	// have left.
	if len(issuer.deleted) != 2 {
		t.Fatalf("removals asked of OpenBao: %v", issuer.deleted)
	}

	// An OpenBao change whose record was lost (the commit failing after
	// OpenBao answered) is recorded by the next call, as recovered.
	name := openbao.AssetIssuer(pg.String())
	lost := fakeAuthority(name, "lost")
	issuer.mu.Lock()
	issuer.issuers[name] = lost
	issuer.mu.Unlock()
	rec = alice.do(http.MethodPost, ca, "")
	expect(t, rec, http.StatusOK, "")
	if got := decode[authority](t, rec); got.Created == nil || *got.Created || got.SHA256 != lost.SHA256 {
		t.Fatalf("found: %+v", got)
	}
	expect(t, alice.do(http.MethodPost, ca, ""), http.StatusOK, "")
	issuer.mu.Lock()
	delete(issuer.issuers, name)
	issuer.mu.Unlock()
	expect(t, alice.do(http.MethodDelete, ca, ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, ca, ""), http.StatusNoContent, "")
	var found []string
	for _, it := range a.auditEvents(carol, acme.ID).Items {
		d := it.Envelope.Data
		if d["resource"] == "asset" && d["sha256"] == lost.SHA256 {
			found = append(found, fmt.Sprint(d["action"], " ", d["recovered"]))
		}
	}
	slices.Sort(found)
	if !slices.Equal(found, []string{"create_client_ca true", "delete_client_ca true"}) {
		t.Fatalf("lost changes recorded as %v", found)
	}

	// It goes with the asset.
	expect(t, alice.do(http.MethodPost, ca, ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodDelete, base+"/assets/"+pg.String(), ""), http.StatusNoContent, "")
	if _, ok := issuer.issuers[openbao.AssetIssuer(pg.String())]; ok {
		t.Fatal("the authority outlived its asset")
	}
	a.srv.DatabaseCAs = nil
}
