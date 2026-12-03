// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	storepkg "github.com/su2626/bastionos/services/controlplane/internal/store"
)

func capKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("bastionos asset cap test key, never use in production: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func capSeal(t *testing.T, format, domain, kid string, key ed25519.PrivateKey, v any) string {
	t.Helper()
	b64 := base64.RawURLEncoding
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, append([]byte(domain), payload...))
	out, err := json.Marshal(license.Envelope{Format: format, V: 1, Kid: kid, Payload: b64.EncodeToString(payload), Sig: b64.EncodeToString(sig)})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// The asset cap of an edition (ADR-0098): over the cap, 7 days of grace,
// then only additions are refused.
func TestAssetCap(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	root, op := capKey("root"), capKey("op")
	store := licensing.New(a.db)
	store.Root = root.Public().(ed25519.PublicKey)
	a.srv.License = store
	a.srv.Inventory.Admit = store.AdmitAsset

	a.user(storepkg.SystemOrgID, "root", authz.RoleOrgAdmin)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rs, alice := a.login("root"), a.login("alice")

	st, err := store.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	reg := capSeal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", root, license.TrustRegistry{
		Version: 1, IssuedAt: now,
		Keys: []license.TrustedKey{{Kid: "op", PublicKey: base64.RawURLEncoding.EncodeToString(op.Public().(ed25519.PublicKey)),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}},
		RevokedKids: []string{}, RevokedLicenseIDs: []string{},
	})
	lic := capSeal(t, license.LicenseFormat, "bastionos-license/v1\n", "op", op, license.Payload{
		LicenseID: "lic-basic", CustomerID: "cus-acme", Edition: license.EditionBasic, MaxAssets: 50,
		Modules: []string{}, SeatPacks: []license.SeatPack{}, BillingCadence: license.CadenceAnnual,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), IssuedAt: now,
		InstanceBinding: st.InstallationID.String(),
	})
	b, _ := json.Marshal(map[string]string{"license": lic, "registry": reg})
	rec := rs.do(http.MethodPut, "/api/v1/system/license", string(b))
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"tier":"basic"`) || !strings.Contains(rec.Body.String(), `"max":50`) ||
		!strings.Contains(rec.Body.String(), `"sso"`) {
		t.Fatalf("basic license: %s", rec.Body)
	}

	base := "/api/v1/orgs/" + acme.ID.String() + "/assets"
	create := func(i int) string {
		return fmt.Sprintf(`{"name":"srv-%02d","address":"10.0.0.%d","platform":"linux"}`, i, i+1)
	}
	for i := range 51 {
		expect(t, alice.do(http.MethodPost, base, create(i)), http.StatusCreated, "")
	}
	// Over the cap, within the grace: still added.
	hdr := map[string]string{"Idempotency-Key": "asset-cap-replay-0001"}
	first := a.do(alice, http.MethodPost, base, create(51), hdr)
	expect(t, first, http.StatusCreated, "")
	rec = rs.do(http.MethodGet, "/api/v1/system/license", "")
	if !strings.Contains(rec.Body.String(), `"used":52`) || !strings.Contains(rec.Body.String(), `"refused_from"`) ||
		!strings.Contains(rec.Body.String(), `"ceiling":60`) {
		t.Fatalf("overage: %s", rec.Body)
	}
	// Within the grace, up to the ceiling only (ADR-0106): the cap and a
	// fifth more.
	for i := 52; i < 60; i++ {
		expect(t, alice.do(http.MethodPost, base, create(i)), http.StatusCreated, "")
	}
	expect(t, alice.do(http.MethodPost, base, create(60)), http.StatusForbidden, "ASSET_LIMIT_REACHED")
	// The grace is over.
	if err := a.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE installation_license SET asset_overage_since = now() - interval '8 days' WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base, create(61)), http.StatusForbidden, "ASSET_LIMIT_REACHED")
	// A replay of a creation committed before is not an addition.
	if replay := a.do(alice, http.MethodPost, base, create(51), hdr); replay.Code != http.StatusCreated || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay: %d %s", replay.Code, replay.Body)
	}
	// What exists keeps working: listing and changing an asset.
	rec = alice.do(http.MethodGet, base+"?limit=1", "")
	expect(t, rec, http.StatusOK, "")
	id := decodeFirstItemID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPatch, base+"/"+id, `{"description":"still here"}`), http.StatusOK, "")
	// Without the license, Community: no cap.
	expect(t, rs.do(http.MethodDelete, "/api/v1/system/license", ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodPost, base, create(61)), http.StatusCreated, "")
}

func decodeFirstItemID(t *testing.T, body string) string {
	t.Helper()
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Items) == 0 {
		t.Fatalf("page %s: %v", body, err)
	}
	return page.Items[0].ID
}
