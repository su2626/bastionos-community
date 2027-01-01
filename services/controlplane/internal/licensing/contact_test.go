// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/usagereport"
)

func modePayload(id string, installation uuid.UUID, mode license.Connection) license.Payload {
	p := editionPayload(id, license.EditionStandard, installation.String())
	p.Connection, p.IssuedAt, p.NotBefore = mode, t0, t0
	return p
}

func answerDoc(t *testing.T, kid string, key ed25519.PrivateKey, a license.Answer) string {
	t.Helper()
	return string(seal(t, license.AnswerFormat, "bastionos-license-status/v1\n", kid, key, a))
}

func extensionDoc(t *testing.T, e license.Extension) []byte {
	t.Helper()
	return seal(t, license.ExtensionFormat, "bastionos-grace-extension/v1\n", "op", opKey, e)
}

// report is the daily report, which a connected license must have.
func report(t *testing.T, s *Store) *usagereport.Report {
	t.Helper()
	rep, err := s.DailyReport(t.Context(), "1.6.4")
	if err != nil || rep == nil {
		t.Fatalf("daily report: %+v %v", rep, err)
	}
	return rep
}

func state(t *testing.T, s *Store) State {
	t.Helper()
	st, err := s.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A connected license: open for 14 days after its start, then after each
// contact; closed past them as an expired license is, reopened by the next
// contact. Importing it again does not start the grace again.
func TestConnectedLicenseCloses(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-contact")
	inst := state(t, s).InstallationID
	doc := licenseDoc(t, modePayload("lic-conn", inst, license.ConnectionConnected))
	st, err := s.Import(ctx, admin, doc, registryDoc(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	if st.Limited != "" || st.Contact.LastAt != nil || st.Contact.Overdue || !st.Contact.ClosesAt.Equal(t0.Add(license.ContactGrace)) {
		t.Fatalf("after the import: %+v", st.Contact)
	}
	if id := s.FirstContactDue(ctx); id != "lic-conn" {
		t.Fatalf("first contact due: %q", id)
	}
	*clock = t0.Add(3 * 24 * time.Hour)
	if st = state(t, s); !st.Contact.Overdue || st.Limited != "" || !st.Opens(license.FeatureSSO) {
		t.Fatalf("overdue: %+v", st)
	}
	*clock = t0.Add(license.ContactGrace)
	st = state(t, s)
	if st.Limited != LimitContact || len(st.Features) != 0 || len(st.Modules) != 0 || st.Tier != license.EditionCommunity || st.Assets.Max == 0 {
		t.Fatalf("closed: %+v", st)
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || open {
		t.Fatalf("gate: %v %v", open, err)
	}
	// Removed and imported again: still closed.
	if _, err := s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if st, err = s.Import(ctx, admin, doc, nil); err != nil || st.Limited != LimitContact {
		t.Fatalf("imported again: %s %v", st.Limited, err)
	}
	// A contact reopens at once, on every node: another store of the same
	// database reads it.
	rep := report(t, s)
	if err := s.RecordContact(ctx, rep, usagereport.Answer{Signed: answerDoc(t, "op", opKey, license.Answer{LicenseID: "lic-conn",
		InstallationID: inst.String(), Status: license.AnswerValid, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)})}); err != nil {
		t.Fatal(err)
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || !open {
		t.Fatalf("gate after the contact: %v %v", open, err)
	}
	other := New(db)
	other.Root, other.now = s.Root, s.now
	if st = state(t, other); st.Limited != "" || !st.Contact.LastAt.Equal(*clock) || !st.Contact.ClosesAt.Equal(clock.Add(license.ContactGrace)) {
		t.Fatalf("other node: %+v", st.Contact)
	}
	// A database restored to before the import knows of no contact: the
	// license imported again is still past its grace, which runs from its
	// signed start.
	if _, err := s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE license_contacts SET answer = NULL`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if st, err = s.Import(ctx, admin, doc, nil); err != nil || st.Limited != LimitContact {
		t.Fatalf("after a restore: %s %v", st.Limited, err)
	}
}

// Only a status in force, signed by a published key, about this license and
// this installation, and no older than the last one, counts.
func TestRecordContactRefusals(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	inst := state(t, s).InstallationID
	if _, err := s.Import(ctx, mustUser(t, db, "lic-refusals"), licenseDoc(t, modePayload("lic-a", inst, license.ConnectionConnected)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	*clock = t0.Add(time.Hour)
	rep := report(t, s)
	if rep.RegistryVersion != 3 {
		t.Fatalf("report: %+v", rep)
	}
	revoked := license.Answer{LicenseID: "lic-a", InstallationID: inst.String(), Status: license.AnswerRevoked,
		IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)}
	good := license.Answer{LicenseID: "lic-a", InstallationID: inst.String(), Status: license.AnswerValid, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)}
	with := func(f func(*license.Answer)) string {
		a := good
		f(&a)
		return answerDoc(t, "op", opKey, a)
	}
	for name, ans := range map[string]usagereport.Answer{
		"unsigned":             {LicenseStatus: "valid"},
		"another key":          {Signed: answerDoc(t, "op", testKey("rogue"), good)},
		"unknown key":          {Signed: answerDoc(t, "op-2", testKey("op-2"), good)},
		"forged revocation":    {Signed: answerDoc(t, "op", testKey("rogue"), revoked)},
		"another license":      {Signed: with(func(a *license.Answer) { a.LicenseID = "lic-b" })},
		"another installation": {Signed: with(func(a *license.Answer) { a.InstallationID = uuid.NewString() })},
		"clock set back": {Signed: with(func(a *license.Answer) {
			a.IssuedAt, a.ExpiresAt = clock.AddDate(0, 0, 3), clock.AddDate(0, 0, 5)
		})},
		"expired": {Signed: with(func(a *license.Answer) {
			a.IssuedAt, a.ExpiresAt = clock.AddDate(0, 0, -3), clock.Add(-time.Second)
		})},
		"valid for too long": {Signed: with(func(a *license.Answer) { a.ExpiresAt = a.IssuedAt.AddDate(1, 0, 0) })},
		"older registry":     {Signed: with(func(*license.Answer) {}), Registry: string(registryDoc(t, 2))},
	} {
		if err := s.RecordContact(ctx, rep, ans); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if st := state(t, s); st.Contact.LastAt != nil || st.Limited != "" {
		t.Fatalf("a refused answer counted: %+v", st)
	}

	// Presented again, a status brings nothing: the grace runs from the
	// date it signs, and one older than the last accepted is refused.
	first := usagereport.Answer{Signed: with(func(*license.Answer) {})}
	at := *clock
	*clock = at.Add(24 * time.Hour)
	if err := s.RecordContact(ctx, rep, first); err != nil {
		t.Fatal(err)
	}
	if c := state(t, s).Contact; !c.ClosesAt.Equal(at.Add(license.ContactGrace)) {
		t.Fatalf("closes at %v", c.ClosesAt)
	}
	revoked.IssuedAt = *clock
	if err := s.RecordContact(ctx, rep, usagereport.Answer{Signed: answerDoc(t, "op", opKey, revoked)}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordContact(ctx, rep, first); err == nil || state(t, s).Reason != ReasonRevoked {
		t.Fatalf("an older status lifted the revocation: %v", err)
	}
}

// A license that says it is isolated, or connected, other than what was
// signed is refused.
func TestModeIsSigned(t *testing.T) {
	s, db, _ := setup(t)
	inst := state(t, s).InstallationID
	doc := licenseDoc(t, modePayload("lic-forged", inst, license.ConnectionConnected))
	var env license.Envelope
	if err := json.Unmarshal(doc, &env); err != nil {
		t.Fatal(err)
	}
	signed, err := b64.DecodeString(env.Payload)
	if err != nil || !strings.Contains(string(signed), `"connected"`) {
		t.Fatalf("payload: %v %s", err, signed)
	}
	env.Payload = b64.EncodeToString([]byte(strings.Replace(string(signed), `"connected"`, `"isolated"`, 1)))
	forged, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Import(t.Context(), mustUser(t, db, "lic-forged"), forged, registryDoc(t, 3))
	refused(t, err, ReasonBadSignature)
}

// A signed revocation applies at once, and stays through a removal and a new
// import, whatever the network does afterwards. A new license works.
func TestRevocationByContact(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-revoke")
	inst := state(t, s).InstallationID
	doc := licenseDoc(t, modePayload("lic-r", inst, license.ConnectionConnected))
	if _, err := s.Import(ctx, admin, doc, registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	rep := report(t, s)
	if err := s.RecordContact(ctx, rep, usagereport.Answer{Signed: answerDoc(t, "op", opKey, license.Answer{LicenseID: "lic-r",
		InstallationID: inst.String(), Status: license.AnswerRevoked, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)})}); err != nil {
		t.Fatal(err)
	}
	st := state(t, s)
	if st.Status != StatusInvalid || st.Reason != ReasonRevoked || st.Limited != LimitInvalid || st.Tier != license.EditionCommunity || len(st.Features) != 0 {
		t.Fatalf("revoked: %+v", st)
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || open {
		t.Fatalf("gate: %v %v", open, err)
	}
	var events int
	if err := db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE convert_from(envelope, 'UTF8') LIKE '%"revoke"%'`).Scan(&events)
	}); err != nil || events != 1 {
		t.Fatalf("audited revocations: %d %v", events, err)
	}
	if _, err := s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := s.Import(ctx, admin, doc, nil)
	refused(t, err, ReasonRevoked)
	_, err = s.Import(ctx, admin, extensionDoc(t, license.Extension{LicenseID: "lic-r", InstallationID: inst.String(), IssuedAt: *clock, Until: clock.AddDate(0, 0, 30)}), nil)
	refused(t, err, ReasonExtension)
	if st, err := s.Import(ctx, admin, licenseDoc(t, modePayload("lic-new", inst, license.ConnectionConnected)), nil); err != nil || st.Limited != "" {
		t.Fatalf("new license: %+v %v", st, err)
	}
}

// The registry that comes with an answer is kept, so that a rotated
// operational key is known; the answer may be signed by the new key.
func TestAnswerCarriesTheRegistry(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	inst := state(t, s).InstallationID
	if _, err := s.Import(ctx, mustUser(t, db, "lic-registry"), licenseDoc(t, modePayload("lic-k", inst, license.ConnectionConnected)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	next := testKey("op-next")
	keys := []license.TrustedKey{}
	for kid, k := range map[string]ed25519.PrivateKey{"op": opKey, "op-next": next} {
		keys = append(keys, license.TrustedKey{Kid: kid, PublicKey: b64.EncodeToString(k.Public().(ed25519.PublicKey)), NotBefore: keyStart, NotAfter: keyStart.AddDate(2, 0, 0)})
	}
	reg := string(seal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", rootKey, license.TrustRegistry{Version: 4, IssuedAt: t0,
		Keys: keys, RevokedKids: []string{}, RevokedLicenseIDs: []string{}}))
	rep := report(t, s)
	ans := usagereport.Answer{Registry: reg, Signed: answerDoc(t, "op-next", next, license.Answer{LicenseID: "lic-k",
		InstallationID: inst.String(), Status: license.AnswerValid, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)})}
	if err := s.RecordContact(ctx, rep, ans); err != nil {
		t.Fatal(err)
	}
	if st := state(t, s); st.RegistryVersion != 4 || st.Contact.LastAt == nil || st.Limited != "" {
		t.Fatalf("after the rotation: %+v", st)
	}
}

// A signed extension moves the closing date, and is only for this license.
func TestGraceExtension(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-extension")
	inst := state(t, s).InstallationID
	ext := license.Extension{LicenseID: "lic-x", InstallationID: inst.String(), IssuedAt: t0, Until: t0.AddDate(0, 0, 40)}
	_, err := s.Import(ctx, admin, extensionDoc(t, ext), registryDoc(t, 3))
	refused(t, err, ReasonExtension)
	if _, err := s.Import(ctx, admin, licenseDoc(t, modePayload("lic-x", inst, license.ConnectionConnected)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	*clock = t0.AddDate(0, 0, 20)
	if st := state(t, s); st.Limited != LimitContact {
		t.Fatalf("closed: %+v", st)
	}
	wrong := ext
	wrong.LicenseID = "lic-y"
	_, err = s.Import(ctx, admin, extensionDoc(t, wrong), nil)
	refused(t, err, ReasonExtension)
	past := ext
	past.Until = clock.Add(-time.Hour)
	_, err = s.Import(ctx, admin, extensionDoc(t, past), nil)
	refused(t, err, ReasonExpired)
	forged := []byte(strings.Replace(string(extensionDoc(t, ext)), `"sig":"`, `"sig":"AA`, 1))
	if _, err = s.Import(ctx, admin, forged, nil); err == nil {
		t.Fatal("forged extension accepted")
	}
	st, err := s.Import(ctx, admin, extensionDoc(t, ext), nil)
	if err != nil || st.Limited != "" || !st.Contact.ClosesAt.Equal(ext.Until) || !st.Contact.ExtendedUntil.Equal(ext.Until) || st.License.LicenseID != "lic-x" {
		t.Fatalf("extended: %+v %v", st, err)
	}
	*clock = ext.Until
	if st := state(t, s); st.Limited != LimitContact {
		t.Fatalf("past the extension: %+v", st)
	}
}

// An isolated license sends nothing and never closes; its report is still
// exported by hand. A license without a mode behaves as before.
func TestIsolatedAndOlderLicenses(t *testing.T) {
	for _, mode := range []license.Connection{license.ConnectionIsolated, license.ConnectionUnset} {
		t.Run("mode "+string(mode), func(t *testing.T) {
			s, db, clock := setup(t)
			ctx := t.Context()
			inst := state(t, s).InstallationID
			if _, err := s.Import(ctx, mustUser(t, db, "lic-iso"), licenseDoc(t, modePayload("lic-i", inst, mode)), registryDoc(t, 3)); err != nil {
				t.Fatal(err)
			}
			*clock = t0.AddDate(0, 6, 0)
			st := state(t, s)
			if st.Limited != "" || st.Contact.ClosesAt != nil || st.Contact.Overdue || st.Contact.Mode != mode {
				t.Fatalf("after six months: %+v", st)
			}
			rep, err := s.DailyReport(ctx, "1.6.4")
			if err != nil || (rep == nil) != (mode == license.ConnectionIsolated) {
				t.Fatalf("daily report: %+v %v", rep, err)
			}
			if rep != nil && rep.RegistryVersion != 0 {
				t.Fatalf("an older license sends %+v", rep)
			}
			if rep, err = s.UsageReport(ctx, "1.6.4"); err != nil || rep == nil || rep.RegistryVersion != 0 {
				t.Fatalf("exported report: %+v %v", rep, err)
			}
		})
	}
}

// The Control Center says that a newer license replaces the stored one: it
// keeps working for the time to import the new one, then closes, whatever
// the later contacts and extensions; the new license opens.
func TestReplacedLicenseCloses(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-replaced")
	inst := state(t, s).InstallationID
	if _, err := s.Import(ctx, admin, licenseDoc(t, modePayload("lic-old", inst, license.ConnectionConnected)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	starts := t0.AddDate(0, 0, 5)
	contact := func() {
		t.Helper()
		if err := s.RecordContact(ctx, report(t, s), usagereport.Answer{Signed: answerDoc(t, "op", opKey, license.Answer{LicenseID: "lic-old",
			InstallationID: inst.String(), Status: license.AnswerSuperseded, SupersededAt: &starts, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)})}); err != nil {
			t.Fatal(err)
		}
	}
	stops := starts.Add(license.ReplacementGrace)
	for day := 1; day < 19; day += 3 {
		*clock = t0.AddDate(0, 0, day)
		contact()
		st := state(t, s)
		if st.Limited != "" || !st.Opens(license.FeatureSSO) || st.Contact.ReplacedAt == nil || !st.Contact.ReplacedAt.Equal(starts) || st.Contact.ClosesAt.After(stops) {
			t.Fatalf("day %d, renewal under way: %+v", day, st)
		}
	}
	*clock = stops
	contact()
	if _, err := s.Import(ctx, admin, extensionDoc(t, license.Extension{LicenseID: "lic-old", InstallationID: inst.String(), IssuedAt: *clock, Until: clock.AddDate(0, 0, 60)}), nil); err != nil {
		t.Fatal(err)
	}
	if st := state(t, s); st.Limited != LimitReplaced || len(st.Features) != 0 || len(st.Modules) != 0 || st.Tier != license.EditionCommunity {
		t.Fatalf("closed: %+v", st)
	}
	next := modePayload("lic-next", inst, license.ConnectionConnected)
	next.IssuedAt, next.NotBefore, next.Supersedes = starts, starts, []string{"lic-old"}
	if _, err := s.Import(ctx, admin, licenseDoc(t, next), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordContact(ctx, report(t, s), usagereport.Answer{Signed: answerDoc(t, "op", opKey, license.Answer{LicenseID: "lic-next",
		InstallationID: inst.String(), Status: license.AnswerValid, IssuedAt: *clock, ExpiresAt: clock.Add(license.AnswerValidity)})}); err != nil {
		t.Fatal(err)
	}
	if st := state(t, s); st.Limited != "" || !st.Opens(license.FeatureSSO) || st.Contact.ReplacedAt != nil {
		t.Fatalf("new license: %+v", st)
	}
}

// Once a license is imported, the ones it signs that it replaces are
// refused, whatever their mode, removed in between or not. One that is not
// in force yet leaves the way back to the current one.
func TestReplacedLicenseIsNotImportedAgain(t *testing.T) {
	for _, mode := range []license.Connection{license.ConnectionConnected, license.ConnectionIsolated, license.ConnectionUnset} {
		t.Run("mode "+string(mode), func(t *testing.T) {
			s, db, clock := setup(t)
			ctx := t.Context()
			admin := mustUser(t, db, "lic-again")
			inst := state(t, s).InstallationID
			old := licenseDoc(t, modePayload("lic-old", inst, mode))
			if _, err := s.Import(ctx, admin, old, registryDoc(t, 3)); err != nil {
				t.Fatal(err)
			}
			next := modePayload("lic-next", inst, license.ConnectionConnected)
			next.NotBefore, next.Supersedes = t0.AddDate(0, 0, 3), []string{"lic-old"}
			if st, err := s.Import(ctx, admin, licenseDoc(t, next), nil); err != nil || st.Limited != LimitNotYetValid {
				t.Fatalf("imported early: %+v %v", st, err)
			}
			if st, err := s.Import(ctx, admin, old, nil); err != nil || st.Limited != "" {
				t.Fatalf("back to the current one: %+v %v", st, err)
			}
			*clock = next.NotBefore
			if _, err := s.Import(ctx, admin, licenseDoc(t, next), nil); err != nil {
				t.Fatal(err)
			}
			_, err := s.Import(ctx, admin, old, nil)
			refused(t, err, ReasonReplaced)
			// Imported by a release that did not record it.
			if err := db.InSystem(ctx, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE license_contacts SET replaced_at = NULL`)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			_, err = s.Import(ctx, admin, old, nil)
			refused(t, err, ReasonReplaced)
			if _, err := s.Remove(ctx); err != nil {
				t.Fatal(err)
			}
			_, err = s.Import(ctx, admin, old, nil)
			refused(t, err, ReasonReplaced)
			if st, err := s.Import(ctx, admin, licenseDoc(t, next), nil); err != nil || st.Limited != "" {
				t.Fatalf("the new license again: %+v %v", st, err)
			}
		})
	}
}

// A registry imported alone, as the license file, keeps the license in place
// and revokes it when it lists it.
func TestRegistryAlone(t *testing.T) {
	s, db, _ := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-registry-alone")
	inst := state(t, s).InstallationID
	// Before any license: kept, and the license then needs none.
	if st, err := s.Import(ctx, admin, registryDoc(t, 3), nil); err != nil || st.Status != StatusNone || st.RegistryVersion != 3 {
		t.Fatalf("without a license: %+v %v", st, err)
	}
	if _, err := s.Import(ctx, admin, licenseDoc(t, modePayload("lic-iso", inst, license.ConnectionIsolated)), nil); err != nil {
		t.Fatal(err)
	}
	_, err := s.Import(ctx, admin, registryDoc(t, 2, "lic-iso"), nil)
	refused(t, err, ReasonRollback)
	_, err = s.Import(ctx, admin, seal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", testKey("other root"),
		license.TrustRegistry{Version: 9, IssuedAt: t0, Keys: []license.TrustedKey{}, RevokedKids: []string{}, RevokedLicenseIDs: []string{"lic-iso"}}), nil)
	refused(t, err, ReasonInvalidRegistry)
	st, err := s.Import(ctx, admin, registryDoc(t, 4), nil)
	if err != nil || st.RegistryVersion != 4 || st.Limited != "" || st.License == nil || st.License.LicenseID != "lic-iso" {
		t.Fatalf("newer registry: %+v %v", st, err)
	}
	st, err = s.Import(ctx, admin, registryDoc(t, 5, "lic-iso"), nil)
	if err != nil || st.Status != StatusInvalid || st.Reason != ReasonRevoked || st.RegistryVersion != 5 || len(st.Features) != 0 {
		t.Fatalf("revoked: %+v %v", st, err)
	}
	for action, want := range map[string]int{"import_registry": 2, "revoke": 1} {
		var n int
		if err := db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE convert_from(envelope, 'UTF8') LIKE '%"action":"' || $1 || '"%'`, action).Scan(&n)
		}); err != nil || n != want {
			t.Fatalf("audited %s: %d %v, want %d", action, n, err, want)
		}
	}
}

// An isolated license is revoked by a newer registry imported on the
// installation, also when it comes with that very license, which is refused.
func TestRegistryOfARefusedLicenseIsKept(t *testing.T) {
	s, db, _ := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-iso-registry")
	inst := state(t, s).InstallationID
	doc := licenseDoc(t, modePayload("lic-iso", inst, license.ConnectionIsolated))
	if _, err := s.Import(ctx, admin, doc, registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	// An older one, or one another root signed, changes nothing.
	_, err := s.Import(ctx, admin, doc, registryDoc(t, 2, "lic-iso"))
	refused(t, err, ReasonRollback)
	if st := state(t, s); st.Limited != "" || st.RegistryVersion != 3 {
		t.Fatalf("after an older registry: %+v", st)
	}
	_, err = s.Import(ctx, admin, doc, registryDoc(t, 4, "lic-iso"))
	refused(t, err, ReasonRevoked)
	if st := state(t, s); st.Reason != ReasonRevoked || st.RegistryVersion != 4 || len(st.Features) != 0 {
		t.Fatalf("revoked by the registry: %+v", st)
	}
	var events int
	if err := db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE convert_from(envelope, 'UTF8') LIKE '%"revoke"%'`).Scan(&events)
	}); err != nil || events != 1 {
		t.Fatalf("audited revocations: %d %v", events, err)
	}
}
