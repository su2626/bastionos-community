// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// Test-only keys, derived from public labels.
func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("bastionos licensing test key, never use in production: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

var (
	b64      = base64.RawURLEncoding
	rootKey  = testKey("root")
	opKey    = testKey("op")
	t0       = time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	oneYear  = t0.AddDate(1, 0, 0)
	keyStart = t0.AddDate(0, -1, 0)
)

func seal(t *testing.T, format, domain, kid string, key ed25519.PrivateKey, v any) []byte {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, append([]byte(domain), payload...))
	out, err := json.Marshal(license.Envelope{Format: format, V: 1, Kid: kid, Payload: b64.EncodeToString(payload), Sig: b64.EncodeToString(sig)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func registryDoc(t *testing.T, version uint64, revoked ...string) []byte {
	t.Helper()
	return seal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", rootKey, license.TrustRegistry{
		Version: version, IssuedAt: t0,
		Keys: []license.TrustedKey{{
			Kid: "op", PublicKey: b64.EncodeToString(opKey.Public().(ed25519.PublicKey)),
			NotBefore: keyStart, NotAfter: keyStart.AddDate(2, 0, 0),
		}},
		RevokedKids: []string{}, RevokedLicenseIDs: append([]string{}, revoked...),
	})
}

func payload(id string, seats int) license.Payload {
	return license.Payload{
		LicenseID: id, CustomerID: "cus-acme", Edition: license.EditionEnterprise,
		Modules:                 []string{"access-workflow", "compliance-center"},
		IncludedPrivilegedUsers: seats, SeatPacks: []license.SeatPack{}, TotalPrivilegedUsers: seats,
		BillingCadence: license.CadenceAnnual, NotBefore: t0.Add(-time.Hour), NotAfter: oneYear,
		GraceDays: 30, IssuedAt: t0.Add(-time.Hour),
	}
}

func licenseDoc(t *testing.T, p license.Payload) []byte {
	t.Helper()
	return seal(t, license.LicenseFormat, "bastionos-license/v1\n", "op", opKey, p)
}

func setup(t *testing.T) (*Store, *store.DB, *time.Time) {
	t.Helper()
	db := storetest.Migrated(t)
	s := New(db)
	s.Root = rootKey.Public().(ed25519.PublicKey)
	clock := t0
	s.now = func() time.Time { return clock }
	return s, db, &clock
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	var r *RefusedError
	if !errors.As(err, &r) || r.Reason != want {
		t.Fatalf("got %v, want refusal %s", err, want)
	}
}

func TestEvaluate(t *testing.T) {
	v := &license.Verified{Payload: payload("lic-1", 2), Status: license.StatusActive}
	seats, modules, limited := evaluate(nil, 5, nil, t0)
	if limited != LimitNoLicense || len(modules) != 0 || seats.Entitled != 0 || seats.OverageSince != nil {
		t.Fatalf("no license: %+v %v %s", seats, modules, limited)
	}
	if seats, modules, limited = evaluate(v, 2, nil, t0); limited != "" || len(modules) != 2 || seats.OverageSince != nil {
		t.Fatalf("within seats: %+v %v %s", seats, modules, limited)
	}
	// Over: the overage starts now, modules keep working for 7 days.
	seats, modules, limited = evaluate(v, 3, nil, t0)
	if limited != "" || len(modules) != 2 || seats.OverageSince == nil || !seats.OverageSince.Equal(t0) || !seats.LimitedFrom.Equal(t0.Add(SeatOverageGrace)) {
		t.Fatalf("overage start: %+v %v %s", seats, modules, limited)
	}
	since := t0.Add(-SeatOverageGrace)
	if _, modules, limited = evaluate(v, 3, &since, t0); limited != LimitSeats || len(modules) != 0 {
		t.Fatalf("overage after 7 days: %v %s", modules, limited)
	}
	// A stored start in the future (clock moved back) restarts now.
	future := t0.Add(time.Hour)
	if seats, _, _ = evaluate(v, 3, &future, t0); !seats.OverageSince.Equal(t0) {
		t.Fatalf("future start: %+v", seats)
	}
	for st, want := range map[license.Status]string{
		license.StatusNotYetValid: LimitNotYetValid, license.StatusExpired: LimitExpired, license.StatusGrace: "",
	} {
		w := *v
		w.Status = st
		if _, _, limited := evaluate(&w, 0, nil, t0); limited != want {
			t.Errorf("%s: %q, want %q", st, limited, want)
		}
	}
	// Community sells no seats: users never exceed them.
	c := *v
	c.Payload.Edition, c.Payload.Modules, c.Payload.TotalPrivilegedUsers = license.EditionCommunity, nil, 0
	if seats, _, limited := evaluate(&c, 100, nil, t0); seats.OverageSince != nil || limited != "" {
		t.Fatalf("community: %+v %s", seats, limited)
	}
	// Neither do the four editions: users are counted, never limited.
	for _, e := range []license.Edition{license.EditionBasic, license.EditionStandard, license.EditionUltimate} {
		n := *v
		n.Payload.Edition, n.Payload.TotalPrivilegedUsers = e, 0
		since := t0.Add(-30 * 24 * time.Hour)
		if seats, modules, limited := evaluate(&n, 100, &since, t0); seats.OverageSince != nil || limited != "" || len(modules) != 2 {
			t.Fatalf("%s: %+v %v %s", e, seats, modules, limited)
		}
	}
	st := State{Modules: []string{"access-workflow"}}
	if !st.Entitled("access-workflow") || st.Entitled("compliance-center") {
		t.Fatal("Entitled")
	}
	st.Limited = LimitSeats
	if st.Entitled("access-workflow") {
		t.Fatal("Entitled while limited")
	}
}

func TestImportAndState(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin")

	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != StatusNone || st.Edition != license.EditionCommunity || st.Limited != LimitNoLicense ||
		st.InstallationID == uuid.Nil || st.License != nil || len(st.Modules) != 0 {
		t.Fatalf("fresh installation: %+v", st)
	}
	install := st.InstallationID

	lic := licenseDoc(t, payload("lic-1", 10))
	_, err = s.Import(ctx, admin, lic, nil)
	refused(t, err, ReasonNoRegistry)
	_, err = s.Import(ctx, admin, lic, []byte(`{"format":"bastionos-trust-registry"}`))
	refused(t, err, ReasonInvalidRegistry)
	// The release's roots: none yet.
	compiled := New(db)
	_, err = compiled.Import(ctx, admin, lic, registryDoc(t, 3))
	refused(t, err, ReasonUntrustedRoot)
	_, err = s.Import(ctx, admin, []byte("{}"), registryDoc(t, 3))
	refused(t, err, ReasonMalformed)
	forged := licenseDoc(t, payload("lic-1", 10))
	forged = []byte(strings.Replace(string(forged), `"kid":"op"`, `"kid":"other"`, 1))
	_, err = s.Import(ctx, admin, forged, registryDoc(t, 3))
	refused(t, err, ReasonUnknownKey)
	_, err = s.Import(ctx, admin, lic, registryDoc(t, 3, "lic-1"))
	refused(t, err, ReasonRevoked)
	old := payload("lic-old", 10)
	old.NotAfter = t0.AddDate(0, 0, -40)
	old.NotBefore, old.IssuedAt = t0.AddDate(0, 0, -50), t0.AddDate(0, 0, -30)
	_, err = s.Import(ctx, admin, licenseDoc(t, old), registryDoc(t, 3))
	refused(t, err, ReasonExpired)
	bound := payload("lic-bound", 10)
	bound.InstanceBinding = uuid.NewString()
	_, err = s.Import(ctx, admin, licenseDoc(t, bound), registryDoc(t, 3))
	refused(t, err, ReasonInstance)
	if st, _ := s.State(ctx); st.Status != StatusNone || st.RegistryVersion != 0 {
		t.Fatalf("a refused import changed the state: %+v", st)
	}

	bound.InstanceBinding = install.String()
	st, err = s.Import(ctx, admin, licenseDoc(t, bound), registryDoc(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != string(license.StatusActive) || st.Edition != license.EditionEnterprise || st.Limited != "" ||
		!slices.Equal(st.Modules, []string{"access-workflow", "compliance-center"}) || st.RegistryVersion != 3 ||
		st.License == nil || st.License.LicenseID != "lic-bound" || st.ImportedBy == nil || *st.ImportedBy != admin ||
		st.Seats.Entitled != 10 || !st.Entitled("access-workflow") {
		t.Fatalf("imported: %+v", st)
	}

	// A new license, with the stored registry.
	if st, err = s.Import(ctx, admin, lic, nil); err != nil || st.License.LicenseID != "lic-1" {
		t.Fatalf("import with the stored registry: %+v %v", st, err)
	}
	// An older registry is refused; a newer one is kept.
	_, err = s.Import(ctx, admin, lic, registryDoc(t, 2))
	refused(t, err, ReasonRollback)
	if st, err = s.Import(ctx, admin, lic, registryDoc(t, 4)); err != nil || st.RegistryVersion != 4 {
		t.Fatalf("newer registry: %+v %v", st, err)
	}

	// Time decides the status: grace, then expired. Premium modules stop;
	// the license stays stored.
	*clock = oneYear.AddDate(0, 0, 10)
	if st, _ = s.State(ctx); st.Status != string(license.StatusGrace) || st.Limited != "" {
		t.Fatalf("grace: %+v", st)
	}
	*clock = oneYear.AddDate(0, 0, 31)
	if st, _ = s.State(ctx); st.Status != string(license.StatusExpired) || st.Limited != LimitExpired || len(st.Modules) != 0 || st.Entitled("access-workflow") {
		t.Fatalf("expired: %+v", st)
	}
	*clock = t0

	// Every import is audited in the system organization.
	recs, _, err := audit.List(ctx, db, store.SystemOrgID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	imports := 0
	for _, r := range recs {
		if strings.Contains(string(r.Envelope), `"resource":"license"`) && strings.Contains(string(r.Envelope), `"action":"import"`) {
			imports++
		}
	}
	if imports != 3 {
		t.Fatalf("%d audited imports, want 3", imports)
	}

	// Removal: Community again, the registry and its version stay.
	if st, err = s.Remove(ctx); err != nil || st.Status != StatusNone || st.Limited != LimitNoLicense || st.RegistryVersion != 4 || st.ImportedAt != nil {
		t.Fatalf("remove: %+v %v", st, err)
	}
	if _, err = s.Remove(ctx); !errors.Is(err, ErrNoLicense) {
		t.Fatalf("remove twice: %v", err)
	}
	_, err = s.Import(ctx, admin, lic, registryDoc(t, 3))
	refused(t, err, ReasonRollback)
}

func TestStoredLicenseInvalid(t *testing.T) {
	s, db, _ := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin2")
	if _, err := s.Import(ctx, admin, licenseDoc(t, payload("lic-1", 10)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	// A release that does not trust this root sees an invalid license, and
	// runs Community.
	st, err := New(db).State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != StatusInvalid || st.Reason != ReasonUntrustedRoot || st.Limited != LimitInvalid || len(st.Modules) != 0 || st.Edition != license.EditionCommunity {
		t.Fatalf("untrusted: %+v", st)
	}
	// The registry version cannot decrease, whatever the application sends.
	err = db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE installation_license SET registry_version = 1 WHERE id = 1`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "23514") && !strings.Contains(err.Error(), "cannot decrease") {
		t.Fatalf("registry version decreased: %v", err)
	}
}

func mustUser(t *testing.T, db *store.DB, name string) uuid.UUID {
	t.Helper()
	ids := iam.New(db)
	u, err := ids.CreateMember(t.Context(), store.SystemOrgID, iam.UserCreate{Username: name, DisplayName: name})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestSeats(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	ids := iam.New(db)
	inv := inventory.New(db)
	org := func(slug string) (uuid.UUID, uuid.UUID) {
		o, err := ids.CreateOrganization(ctx, slug, slug)
		if err != nil {
			t.Fatal(err)
		}
		a, err := inv.CreateAsset(ctx, o.ID, inventory.AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		return o.ID, a.ID
	}
	member := func(o uuid.UUID, name string) uuid.UUID {
		u, err := ids.CreateMember(ctx, o, iam.UserCreate{Username: name, DisplayName: name})
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	policy := func(o uuid.UUID, in access.Input) {
		t.Helper()
		if err := db.InOrg(ctx, o, func(tx pgx.Tx) error { _, err := access.CreateTx(ctx, tx, o, in); return err }); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		t.Helper()
		n, err := s.CountSeats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	acme, web := org("acme")
	beta, db1 := org("beta")
	alice, bob, carol, dave, erin := member(acme, "alice"), member(acme, "bob"), member(acme, "carol"), member(acme, "dave"), member(acme, "erin")
	if err := ids.AddMember(ctx, beta, alice); err != nil {
		t.Fatal(err)
	}
	ops, err := ids.CreateGroup(ctx, acme, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	old, err := ids.CreateGroup(ctx, acme, iam.GroupCreate{Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct{ g, u uuid.UUID }{{ops.ID, bob}, {ops.ID, alice}, {old.ID, dave}} {
		if err := ids.AddGroupMember(ctx, acme, m.g, m.u, "manual"); err != nil {
			t.Fatal(err)
		}
	}
	disabled := iam.StatusDisabled
	if _, err := ids.UpdateGroup(ctx, acme, old.ID, iam.GroupUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	past := t0.AddDate(-1, 0, 0)
	pastEnd := past.AddDate(0, 1, 0)
	policy(acme, access.Input{Name: "alice", Effect: access.EffectAllow, Users: []uuid.UUID{alice}, Assets: []uuid.UUID{web}})
	policy(acme, access.Input{Name: "ops", Effect: access.EffectAllow, Groups: []uuid.UUID{ops.ID}, Assets: []uuid.UUID{web}})
	policy(acme, access.Input{Name: "old group", Effect: access.EffectAllow, Groups: []uuid.UUID{old.ID}, Assets: []uuid.UUID{web}})
	policy(acme, access.Input{Name: "deny carol", Effect: access.EffectDeny, Users: []uuid.UUID{carol}, Assets: []uuid.UUID{web}})
	policy(acme, access.Input{Name: "disabled", Effect: access.EffectAllow, Status: "disabled", Users: []uuid.UUID{carol}, Assets: []uuid.UUID{web}})
	policy(acme, access.Input{Name: "ended", Effect: access.EffectAllow, Users: []uuid.UUID{erin}, Assets: []uuid.UUID{web}, ValidFrom: &past, ValidUntil: &pastEnd})
	policy(beta, access.Input{Name: "alice in beta", Effect: access.EffectAllow, Users: []uuid.UUID{alice}, Assets: []uuid.UUID{db1}})
	// alice (twice, two organizations) and bob through ops: dave's group is
	// disabled, carol is only denied or in a disabled policy, erin's policy
	// has ended.
	if n := count(); n != 2 {
		t.Fatalf("seats: %d, want 2", n)
	}

	admin := mustUser(t, db, "lic-admin3")
	if _, err := s.Import(ctx, admin, licenseDoc(t, payload("lic-1", 1)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Seats.Used != 2 || st.Seats.Entitled != 1 || st.Seats.OverageSince == nil || !st.Seats.OverageSince.Equal(t0) || st.Limited != "" {
		t.Fatalf("overage starts: %+v", st)
	}
	// The start is kept.
	*clock = t0.Add(6 * 24 * time.Hour)
	if st, _ = s.State(ctx); !st.Seats.OverageSince.Equal(t0) || st.Limited != "" {
		t.Fatalf("overage after 6 days: %+v", st)
	}
	*clock = t0.Add(7 * 24 * time.Hour)
	if st, _ = s.State(ctx); st.Limited != LimitSeats || len(st.Modules) != 0 {
		t.Fatalf("overage after 7 days: %+v", st)
	}
	// Importing the license again, or removing it and importing it again,
	// does not restart the grace period.
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-1", 1)), nil); err != nil || st.Limited != LimitSeats || !st.Seats.OverageSince.Equal(t0) {
		t.Fatalf("re-import during an overage: %+v %v", st, err)
	}
	if _, err = s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-2", 1)), nil); err != nil || st.Limited != LimitSeats || !st.Seats.OverageSince.Equal(t0) {
		t.Fatalf("remove and import during an overage: %+v %v", st, err)
	}
	// A license with enough seats ends it.
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-3", 5)), nil); err != nil || st.Limited != "" || st.Seats.OverageSince != nil {
		t.Fatalf("enough seats: %+v %v", st, err)
	}
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-1", 1)), nil); err != nil || st.Limited != "" || !st.Seats.OverageSince.Equal(*clock) {
		t.Fatalf("a new overage starts now: %+v %v", st, err)
	}
	// Disabling bob ends the overage.
	if _, err := ids.UpdateUser(ctx, bob, iam.UserUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.State(ctx); st.Seats.Used != 1 || st.Seats.OverageSince != nil || st.Limited != "" || len(st.Modules) != 2 {
		t.Fatalf("back within seats: %+v", st)
	}
	// A disabled organization's policies count no more.
	if _, err := ids.UpdateOrganization(ctx, acme, iam.OrganizationUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("seats with acme disabled: %d, want 1 (alice in beta)", n)
	}
}
