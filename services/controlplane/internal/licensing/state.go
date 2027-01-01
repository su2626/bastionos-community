// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// evaluate computes the entitlements of a verified license (nil for none)
// with used privileged users at now. overageSince is the stored start of a
// seat overage; the returned one is what must be stored.
func evaluate(v *license.Verified, used int, overageSince *time.Time, now time.Time) (Seats, []string, string) {
	seats := Seats{Used: used}
	if v == nil {
		return seats, []string{}, LimitNoLicense
	}
	p := v.Payload
	seats.Entitled = p.TotalPrivilegedUsers
	// Only the legacy editions sell seats (ADR-0098): Community and the
	// four editions have nothing to exceed, users are counted only.
	if p.Edition.Legacy() && used > seats.Entitled {
		since := now
		if overageSince != nil && !overageSince.After(now) {
			since = *overageSince
		}
		until := since.Add(SeatOverageGrace)
		seats.OverageSince, seats.LimitedFrom = &since, &until
	}
	modules := append([]string{}, p.Modules...)
	switch {
	case v.Status == license.StatusNotYetValid:
		return seats, []string{}, LimitNotYetValid
	case v.Status == license.StatusExpired:
		return seats, []string{}, LimitExpired
	case seats.LimitedFrom != nil && !now.Before(*seats.LimitedFrom):
		return seats, []string{}, LimitSeats
	}
	return seats, modules, ""
}

// ClockWriteInterval is how far the clock must be ahead of the latest time
// seen before State stores it again. Storing every reading made every
// State a write on the single license row; with this the stored time lags
// by at most one minute, so a clock moved back is noticed once it is more
// than ClockTolerance, plus at most this minute, behind.
const ClockWriteInterval = time.Minute

// State returns the license and what it entitles now. It records the start
// and the end of a seat or asset overage, and the latest time seen.
//
// The license row is read without a lock. It is locked and written only
// when something must change: an overage starts or ends, or the clock is
// more than ClockWriteInterval ahead of the latest time seen.
func (s *Store) State(ctx context.Context) (State, error) {
	s.computed.Add(1)
	used, err := s.CountSeats(ctx)
	if err != nil {
		return State{}, err
	}
	assets, err := s.CountAssets(ctx)
	if err != nil {
		return State{}, err
	}
	var st State
	stale := false
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1`))
		if err != nil {
			return err
		}
		now := s.now()
		st = s.stateWith(r, used, assets, now)
		seats, assetsSince := overageStarts(r, st)
		stale = !sameTime(seats, r.overageSince) || !sameTime(assetsSince, r.assetsSince) ||
			r.clockSeenAt == nil || now.After(r.clockSeenAt.Add(ClockWriteInterval))
		return nil
	})
	if err != nil || !stale {
		return st, err
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// Read again under the lock: the row may have changed meanwhile.
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		now := s.now()
		st = s.stateWith(r, used, assets, now)
		seats, assetsSince := overageStarts(r, st)
		seen := r.clockSeenAt
		if seen == nil || now.After(*seen) {
			seen = &now
		}
		if !sameTime(seats, r.overageSince) || !sameTime(assetsSince, r.assetsSince) || !sameTime(seen, r.clockSeenAt) {
			_, err = tx.Exec(ctx, `UPDATE installation_license SET seat_overage_since = $1, asset_overage_since = $2,
					clock_seen_at = $3 WHERE id = 1`, seats, assetsSince, seen)
		}
		return err
	})
	return st, err
}

// overageStarts returns the starts of the seat and asset overages to
// store. Only a valid license measures an overage. Without one, the stored
// starts stay: removing and importing a license again must not restart a
// grace period.
func overageStarts(r row, st State) (seats, assets *time.Time) {
	if st.License == nil {
		return r.overageSince, r.assetsSince
	}
	return st.Seats.OverageSince, st.Assets.OverageSince
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// stateWith computes the state with used privileged users and assets
// assets; assets < 0 when they were not counted.
func (s *Store) stateWith(r row, used, assets int, now time.Time) State {
	st := State{
		InstallationID:  r.installationID,
		Status:          StatusNone,
		Edition:         license.EditionCommunity,
		Tier:            license.EditionCommunity,
		Features:        []license.Feature{},
		RegistryVersion: uint64(max(r.registryVersion, 0)),
		ImportedAt:      r.importedAt,
		ImportedBy:      r.importedBy,
	}
	var v *license.Verified
	if r.license != nil {
		var why string
		var reg *license.TrustRegistry
		reg, v, why = s.verify(r, now)
		if v == nil {
			st.Status, st.Reason = StatusInvalid, why
		} else {
			st.Status, st.Edition = string(v.Status), v.Payload.Edition
			st.License = inspection(reg, v)
			st.Contact = r.contact(reg, v, now)
		}
	}
	st.Seats, st.Modules, st.Limited = evaluate(v, used, r.overageSince, now)
	if st.Status == StatusInvalid {
		st.Limited = LimitInvalid
	}
	if st.Limited == "" && st.Contact.Limit != "" {
		st.Modules, st.Limited = []string{}, st.Contact.Limit
	}
	if r.clockSeenAt != nil && now.Before(r.clockSeenAt.Add(-ClockTolerance)) {
		st.ClockBehind = true
		if v != nil {
			st.Modules, st.Limited = []string{}, LimitClock
		}
	}
	if assets >= 0 {
		st.Assets = evaluateAssets(v, assets, r.assetsSince, now)
	}
	if v != nil && st.Limited == "" {
		st.Tier = v.Payload.Edition.Tier()
		st.Features = license.Features(st.Tier)
	}
	return st
}

// evaluateAssets measures the assets against the cap of a verified license
// (nil for none: no cap). since is the stored start of an overage.
func evaluateAssets(v *license.Verified, used int, since *time.Time, now time.Time) Assets {
	a := Assets{Used: used}
	if v == nil {
		return a
	}
	a.Max = v.Payload.AssetCap()
	a.Ceiling = AssetGraceCeiling(a.Max)
	if a.Max > 0 && used > a.Max {
		start := now
		if since != nil && !since.After(now) {
			start = *since
		}
		until := start.Add(AssetOverageGrace)
		a.OverageSince, a.RefusedFrom = &start, &until
	}
	return a
}

func inspection(reg *license.TrustRegistry, v *license.Verified) *license.Inspection {
	p := v.Payload
	modules := append([]string{}, p.Modules...)
	return &license.Inspection{
		RegistryVersion:      reg.Version,
		Kid:                  v.Kid,
		Status:               v.Status,
		LicenseID:            p.LicenseID,
		CustomerID:           p.CustomerID,
		Edition:              p.Edition,
		Tier:                 p.Edition.Tier(),
		MaxAssets:            p.AssetCap(),
		Features:             license.Features(p.Edition),
		Modules:              modules,
		TotalPrivilegedUsers: p.TotalPrivilegedUsers,
		NotBefore:            p.NotBefore,
		NotAfter:             p.NotAfter,
		GraceUntil:           p.NotAfter.Add(time.Duration(p.GraceDays) * 24 * time.Hour),
		InstanceBinding:      p.InstanceBinding,
		Connection:           p.Connection,
	}
}

// Import verifies a license, with a trust registry or the stored one, and
// makes it the installation's license. A seat overage under way keeps its
// start: the next State ends it only if the seats now suffice. An expired license, one bound to
// another installation, or an older registry than one already accepted is
// refused with a *RefusedError; with a license in place, a newer registry
// that came with it is kept all the same. The import is audited.
//
// licenseDoc may be the file a license is delivered in, which carries a
// registry too (control center ADR-0011): its registry is used unless
// registryDoc is given. Both are verified as if imported apart. It may also
// be a grace extension for the stored license (ADR-0162), or a trust
// registry alone, which leaves the stored license in place.
func (s *Store) Import(ctx context.Context, by uuid.UUID, licenseDoc, registryDoc []byte) (State, error) {
	if lic, reg, ok := license.SplitBundle(licenseDoc); ok {
		licenseDoc = lic
		if registryDoc == nil {
			registryDoc = reg
		}
	}
	if registryDoc == nil && license.IsRegistry(licenseDoc) {
		err := s.importRegistry(ctx, licenseDoc)
		s.forget()
		if err != nil {
			return State{}, err
		}
		return s.State(ctx)
	}
	if license.IsExtension(licenseDoc) {
		err := s.importExtension(ctx, licenseDoc, registryDoc)
		s.forget()
		if err != nil {
			return State{}, err
		}
		return s.State(ctx)
	}
	now := s.now()
	var refusal *RefusedError
	err := s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		stored := r
		_, current, _ := s.verify(r, now)
		if registryDoc != nil {
			r.registry = registryDoc
		}
		r.license = licenseDoc
		reg, v, why := s.verify(r, now)
		refuse := func(why string) error {
			refusal = &RefusedError{Reason: why}
			return s.keepRegistry(ctx, tx, stored, registryDoc, reg, current, now)
		}
		if v == nil {
			return refuse(why)
		}
		// The stored license may have been imported by a release that did
		// not record what it replaces.
		if current != nil {
			if err := markReplaced(ctx, tx, current.Payload); err != nil {
				return err
			}
		}
		// What is known of the license from an earlier import, a
		// revocation maybe.
		r.answer, r.extension = nil, nil
		var replaced *time.Time
		if err := tx.QueryRow(ctx, `SELECT answer, extension, replaced_at FROM license_contacts WHERE license_id = $1`,
			v.Payload.LicenseID).Scan(&r.answer, &r.extension, &replaced); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		reg, v, why = s.verify(r, now)
		if v == nil {
			return refuse(why)
		}
		if v.Status == license.StatusExpired {
			return refuse(ReasonExpired)
		}
		if replaced != nil && !now.Before(*replaced) {
			return refuse(ReasonReplaced)
		}
		if v.Payload.IssuedAt.After(now.Add(ClockTolerance)) {
			return refuse(ReasonIssuedInFuture)
		}
		version := max(int64(min(reg.Version, uint64(1<<62))), r.registryVersion) //nolint:gosec // bounded above
		if _, err := tx.Exec(ctx, `UPDATE installation_license SET license = $1, registry = $2, registry_version = $3,
				imported_at = $4, imported_by = $5, updated_at = $4, license_id = $6 WHERE id = 1`,
			r.license, r.registry, version, now, importer(by), v.Payload.LicenseID); err != nil {
			return err
		}
		p := v.Payload
		if err := markReplaced(ctx, tx, p); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"license_id": p.LicenseID},
			Data: audit.Change("license", "import", p.LicenseID, map[string]any{
				"edition": string(p.Edition), "max_assets": p.MaxAssets, "modules": p.Modules, "total_privileged_users": p.TotalPrivilegedUsers,
				"not_after": p.NotAfter.UTC().Format(time.RFC3339), "registry_version": reg.Version, "kid": v.Kid, "connection": string(p.Connection),
			}),
		})
	})
	s.forget()
	if err != nil {
		return State{}, err
	}
	if refusal != nil {
		return State{}, refusal
	}
	return s.State(ctx)
}

// importRegistry stores a trust registry imported alone, under the checks
// of one that comes with a license: signed by the root, never older than
// the stored one. It is how an isolated license is revoked (ADR-0162).
func (s *Store) importRegistry(ctx context.Context, doc []byte) error {
	now := s.now()
	return s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		_, current, _ := s.verify(r, now)
		r.registry = doc
		reg, _, why := s.verify(r, now)
		if reg == nil {
			return &RefusedError{Reason: why}
		}
		version := max(int64(min(reg.Version, uint64(1<<62))), r.registryVersion) //nolint:gosec // bounded above
		if _, err := tx.Exec(ctx, `UPDATE installation_license SET registry = $1, registry_version = $2, updated_at = $3 WHERE id = 1`,
			doc, version, now); err != nil {
			return err
		}
		action, id := "import_registry", "none"
		if current != nil {
			id = current.Payload.LicenseID
			if why == ReasonRevoked {
				action = "revoke"
			}
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"license_id": id},
			Data:   audit.Change("license", action, id, map[string]any{"registry_version": version}),
		})
	})
}

// keepRegistry stores the registry that came with a refused license when a
// license is in place and it is newer than the stored one: it is signed by the root on its own, and may
// revoke the license in place, whose revocation is then audited.
func (s *Store) keepRegistry(ctx context.Context, tx pgx.Tx, stored row, doc []byte, reg *license.TrustRegistry, current *license.Verified, now time.Time) error {
	version := int64(0)
	if reg != nil {
		version = int64(min(reg.Version, uint64(1<<62))) //nolint:gosec // bounded
	}
	if doc == nil || current == nil || version <= stored.registryVersion {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE installation_license SET registry = $1, registry_version = $2, updated_at = $3 WHERE id = 1`,
		doc, version, now); err != nil {
		return err
	}
	stored.registry, stored.registryVersion = doc, version
	if _, _, why := s.verify(stored, now); why != ReasonRevoked {
		return nil
	}
	id := current.Payload.LicenseID
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
		Target: map[string]string{"license_id": id},
		Data:   audit.Change("license", "revoke", id, map[string]any{"registry_version": version}),
	})
}

// importer is the user who imported, NULL for "license import" on the
// command line (uuid.Nil), which has no user behind it.
func importer(by uuid.UUID) *uuid.UUID {
	if by == uuid.Nil {
		return nil
	}
	return &by
}

// ErrNoLicense is returned by Remove when there is no license.
var ErrNoLicense = errors.New("no license")

// Remove takes the license away: the installation runs Community. The
// trust registry and its version stay. The removal is audited.
func (s *Store) Remove(ctx context.Context) (State, error) {
	err := s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		if r.license == nil {
			return ErrNoLicense
		}
		id := "unknown"
		if _, v, _ := s.verify(r, s.now()); v != nil {
			id = v.Payload.LicenseID
			if err := markReplaced(ctx, tx, v.Payload); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE installation_license SET license = NULL, license_id = NULL, imported_at = NULL, imported_by = NULL,
				updated_at = now() WHERE id = 1`); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"license_id": id},
			Data:   audit.Change("license", "remove", id, nil),
		})
	})
	s.forget()
	if err != nil {
		return State{}, err
	}
	return s.State(ctx)
}

// CountAssets counts the assets of the bastion: every asset of every
// organization, the system one included (PT2-01), active or disabled
// (ADR-0098). One query, whatever the number of organizations: the
// function of migration 0089 reads across the organizations.
func (s *Store) CountAssets(ctx context.Context) (int, error) {
	var total int
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT bastionos_license_asset_count()`).Scan(&total)
	})
	return total, err
}

// CountSeats counts the privileged human users of the installation: the
// enabled users that an active allow policy of an active organization
// names, directly or through an active group, with at least one action,
// and that is not past its validity window. A user counts once, whatever
// the number of organizations. Each organization is read in its own scope
// (row-level security).
//
// Denies are not subtracted: a user named by an allow counts even when a
// deny takes everything away, so the count never depends on conditions
// (schedules, networks) evaluated at connection time.
func (s *Store) CountSeats(ctx context.Context) (int, error) {
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// The system organization included, as for assets (PT2-01).
		rows, err := tx.Query(ctx, `SELECT id FROM organizations WHERE status = 'active' ORDER BY id`)
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return 0, err
	}
	users := map[uuid.UUID]struct{}{}
	for _, org := range orgs {
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `
				SELECT DISTINCT u.id
				FROM access_policies p
				JOIN access_policy_subjects s ON s.org_id = p.org_id AND s.policy_id = p.id
				LEFT JOIN groups g ON g.org_id = s.org_id AND g.id = s.group_id
				LEFT JOIN group_members gm ON gm.org_id = s.org_id AND gm.group_id = s.group_id
				JOIN users u ON u.id = COALESCE(s.user_id, gm.user_id)
				WHERE p.effect = 'allow' AND p.status = 'active' AND cardinality(p.actions) > 0
				  AND (p.valid_until IS NULL OR p.valid_until > now())
				  AND (s.group_id IS NULL OR g.status = 'active')
				  AND u.status = 'active'`)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			if err != nil {
				return err
			}
			for _, id := range ids {
				users[id] = struct{}{}
			}
			return broadSeats(ctx, tx, org, users)
		})
		if err != nil {
			return 0, err
		}
	}
	return len(users), nil
}

// broadSeats adds to users the active members of org that an allow naming
// every user, or users by attributes, gives access to (ADR-0160).
func broadSeats(ctx context.Context, tx pgx.Tx, org uuid.UUID, users map[uuid.UUID]struct{}) error {
	rows, err := tx.Query(ctx, `
		SELECT all_users, user_filter FROM access_policies p
		WHERE p.effect = 'allow' AND p.status = 'active' AND cardinality(p.actions) > 0
		  AND (p.valid_until IS NULL OR p.valid_until > now())
		  AND (p.all_users OR p.user_filter <> '[]')`)
	if err != nil {
		return err
	}
	var all bool
	var raw []byte
	var filters []access.Filter
	everyone := false
	if _, err := pgx.ForEachRow(rows, []any{&all, &raw}, func() error {
		if all {
			everyone = true
			return nil
		}
		f, err := access.DecodeFilter(raw)
		filters = append(filters, f)
		return err
	}); err != nil {
		return err
	}
	if !everyone && len(filters) == 0 {
		return nil
	}
	rows, err = tx.Query(ctx, `SELECT u.id FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND u.status = 'active'`, org)
	if err != nil {
		return err
	}
	members, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range members {
		if _, ok := users[id]; ok {
			continue
		}
		if everyone {
			users[id] = struct{}{}
			continue
		}
		attrs, _, err := access.UserAttrsTx(ctx, tx, org, id)
		if err != nil {
			return err
		}
		for _, f := range filters {
			if f.Match(attrs) {
				users[id] = struct{}{}
				break
			}
		}
	}
	return nil
}

// Document returns the stored license document, byte for byte, or nil
// when none is stored: `bastionos upgrade --edition` presents it to the
// Control Center for the Enterprise archive (ADR-0098).
func (s *Store) Document(ctx context.Context) ([]byte, error) {
	var doc []byte
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT license FROM installation_license WHERE id = 1`).Scan(&doc)
	})
	if len(doc) == 0 {
		doc = nil
	}
	return doc, err
}
