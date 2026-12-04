// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	storepkg "github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// capDocs seals a trust registry and a Basic license (50 assets, grace
// ceiling 60) bound to installation.
func capDocs(t *testing.T, root ed25519.PrivateKey, installation uuid.UUID) (lic, reg string) {
	t.Helper()
	op := capKey("op")
	now := time.Now().UTC().Truncate(time.Second)
	reg = capSeal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", root, license.TrustRegistry{
		Version: 1, IssuedAt: now,
		Keys: []license.TrustedKey{{Kid: "op", PublicKey: base64.RawURLEncoding.EncodeToString(op.Public().(ed25519.PublicKey)),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}},
		RevokedKids: []string{}, RevokedLicenseIDs: []string{},
	})
	lic = capSeal(t, license.LicenseFormat, "bastionos-license/v1\n", "op", op, license.Payload{
		LicenseID: "lic-basic", CustomerID: "cus-acme", Edition: license.EditionBasic, MaxAssets: 50,
		Modules: []string{}, SeatPacks: []license.SeatPack{}, BillingCadence: license.CadenceAnnual,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), IssuedAt: now,
		InstanceBinding: installation.String(),
	})
	return lic, reg
}

// capAPI is a test API under a Basic license with 59 assets in an
// organization: one below the grace ceiling.
func capAPI(t *testing.T) (a *testAPI, store *licensing.Store, rs, alice *session, org uuid.UUID, base string) {
	t.Helper()
	a = newTestAPI(t)
	ctx := t.Context()
	root := capKey("root")
	store = licensing.New(a.db)
	store.Root = root.Public().(ed25519.PublicKey)
	a.srv.License = store
	a.srv.Inventory.Admit = store.AdmitAsset

	a.user(storepkg.SystemOrgID, "root", authz.RoleOrgAdmin)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rs, alice = a.login("root"), a.login("alice")
	st, err := store.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lic, reg := capDocs(t, root, st.InstallationID)
	b, _ := json.Marshal(map[string]string{"license": lic, "registry": reg})
	expect(t, rs.do(http.MethodPut, "/api/v1/system/license", string(b)), http.StatusOK, "")
	base = "/api/v1/orgs/" + acme.ID.String() + "/assets"
	for i := range 59 {
		expect(t, alice.do(http.MethodPost, base, fmt.Sprintf(`{"name":"srv-%03d","address":"10.0.0.%d","platform":"linux"}`, i, i+1)), http.StatusCreated, "")
	}
	return a, store, rs, alice, acme.ID, base
}

// burst sends n concurrent creations and returns how many were created
// and how many refused by the cap. It fails when they do not all answer:
// a creation must never wait for a second connection of the pool.
func burst(t *testing.T, alice *session, base string, n int) (created, refused int) {
	t.Helper()
	var ok, limit, other atomic.Int32
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				rec := alice.do(http.MethodPost, base, fmt.Sprintf(`{"name":"burst-%03d","address":"10.2.0.%d","platform":"linux"}`, i, i+1))
				switch rec.Code {
				case http.StatusCreated:
					ok.Add(1)
				case http.StatusForbidden:
					limit.Add(1)
				default:
					other.Add(1)
				}
			})
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("%d concurrent POST /assets still blocked after 20s: the connection pool is exhausted", n)
	}
	if other.Load() != 0 {
		t.Fatalf("%d creations answered neither 201 nor 403", other.Load())
	}
	return int(ok.Load()), int(limit.Load())
}

// Concurrent creations cannot pass the grace ceiling together (ADR-0106):
// the count and the INSERT are one step, and more requests than the pool
// has connections all answer.
func TestAssetCapConcurrent(t *testing.T) {
	a, store, rs, alice, org, base := capAPI(t)
	ctx := t.Context()
	created, refused := burst(t, alice, base, 30)
	if created != 1 || refused != 29 {
		t.Errorf("at 59 assets under a ceiling of 60: %d created, %d refused", created, refused)
	}
	if n, err := store.CountAssets(ctx); err != nil || n != 60 {
		t.Fatalf("assets: %d %v", n, err)
	}
	// The rest of the control plane still answers.
	expect(t, rs.do(http.MethodGet, "/api/v1/system/license", ""), http.StatusOK, "")

	// The count of the admission is that of the license, from the scope of
	// one organization, which it leaves as it was.
	a.user(storepkg.SystemOrgID, "ops", authz.RoleOrgAdmin)
	if _, err := a.srv.Inventory.CreateAsset(ctx, storepkg.SystemOrgID, inventory.AssetCreate{Name: "sys", Address: "10.9.0.1", Platform: "linux"}); err != nil {
		t.Fatal(err)
	}
	if err := a.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var all, own int
		var scope string
		if err := tx.QueryRow(ctx, `SELECT bastionos_license_asset_count()`).Scan(&all); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), current_setting('bastionos.org_id') FROM assets`).Scan(&own, &scope); err != nil {
			return err
		}
		if all != 61 || own != 60 || scope != org.String() {
			t.Errorf("count: %d for the license, %d in scope %s", all, own, scope)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Community has no cap: concurrent creations take no lock, count nothing
// and are all accepted.
func TestAssetCreationConcurrentCommunity(t *testing.T) {
	_, store, rs, alice, _, base := capAPI(t)
	expect(t, rs.do(http.MethodDelete, "/api/v1/system/license", ""), http.StatusOK, "")
	if created, refused := burst(t, alice, base, 30); created != 30 || refused != 0 {
		t.Errorf("community: %d created, %d refused", created, refused)
	}
	if n, err := store.CountAssets(t.Context()); err != nil || n != 89 {
		t.Fatalf("assets: %d %v", n, err)
	}
}

// The admission of an asset uses the connection of the transaction that
// adds it and no other: with a pool of one connection, creating and
// importing an asset work, with and without a cap.
func TestAssetAdmissionSingleConnection(t *testing.T) {
	db := storetest.MigratedConns(t, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	root := capKey("root")
	lic := licensing.New(db)
	lic.Root = root.Public().(ed25519.PublicKey)
	inv := inventory.New(db)
	inv.Admit = lic.AdmitAsset
	org := storepkg.SystemOrgID
	add := func(i int) error {
		_, _, err := inv.ImportAsset(ctx, org, "infrastructure-discovery", fmt.Sprintf("item-%d", i),
			inventory.AssetCreate{Name: fmt.Sprintf("srv-%03d", i), Address: fmt.Sprintf("10.0.1.%d", i+1), Platform: "linux"})
		return err
	}
	if err := add(0); err != nil {
		t.Fatalf("community: %v", err)
	}
	st, err := lic.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	licDoc, regDoc := capDocs(t, root, st.InstallationID)
	if _, err := lic.Import(ctx, uuid.Nil, []byte(licDoc), []byte(regDoc)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 60; i++ {
		if err := add(i); err != nil {
			t.Fatalf("asset %d: %v", i, err)
		}
	}
	// Over the cap since the 51st: the start of the overage was recorded.
	if st, err = lic.State(ctx); err != nil || st.Assets.Used != 60 || st.Assets.OverageSince == nil {
		t.Fatalf("state: %+v %v", st.Assets, err)
	}
	if err := add(60); !errors.Is(err, inventory.ErrAssetLimit) {
		t.Fatalf("at the ceiling: %v", err)
	}
	// An item imported before is updated, never refused.
	if err := add(3); err != nil {
		t.Fatalf("update at the ceiling: %v", err)
	}
}
