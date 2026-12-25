// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package licensing holds the installation's license and what it entitles
// (EP-LIC-02, ADR-0013, docs/features/LICENSE-VERIFICATION.md).
//
// The license and its trust registry are stored as imported and verified
// again on every read (libs/go/license), so time, a newer registry and the
// number of privileged users decide the entitlements now, without a job.
//
// Entitlements only gate premium modules. Nothing in this package may
// refuse a core feature: with no license, an invalid one or an expired one
// the installation runs Community, which is the whole core.
package licensing

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// SeatOverageGrace is how long privileged users may exceed the license's
// seats before premium modules are limited (product owner, 2026-11-17).
const SeatOverageGrace = 7 * 24 * time.Hour

// AssetOverageGrace is how long the assets may exceed the edition's cap
// before adding assets is refused (product owner, 2026-11-24). Nothing that
// exists is ever cut.
const AssetOverageGrace = 7 * 24 * time.Hour

// AssetGraceCeiling is the most assets an installation may hold during the
// grace of an overage (ADR-0106): the cap and a fifth more, at least 5
// more (Basic 60, Standard 600). Beyond it additions are refused at once,
// so that a grace cannot be used to load assets the edition does not
// allow and keep them afterwards. 0 for no cap.
func AssetGraceCeiling(maxAssets int) int {
	if maxAssets <= 0 {
		return 0
	}
	return maxAssets + max(maxAssets/5, 5)
}

// ClockTolerance is how far behind the latest time seen the clock may be
// before it counts as moved back (ADR-0098).
const ClockTolerance = 24 * time.Hour

// Status of the installation's license.
const (
	StatusNone    = "none"    // no license: Community
	StatusInvalid = "invalid" // stored but no longer verifies: Community
)

// Why premium modules are limited.
const (
	LimitNoLicense   = "no_license"
	LimitInvalid     = "invalid"
	LimitNotYetValid = "not_yet_valid"
	LimitExpired     = "expired"
	LimitSeats       = "seat_overage"
	// LimitClock: the clock is more than ClockTolerance behind the latest
	// time seen; the license counts as expired until it catches up.
	LimitClock = "clock_rollback"
	// LimitContact: a connected license without a contact with the
	// Control Center for license.ContactGrace (ADR-0162).
	LimitContact = "no_contact"
	// LimitReplaced: a connected license that a newer one has replaced for
	// license.ReplacementGrace (ADR-0162).
	LimitReplaced = "replaced"
)

// Refusal reasons, of an import or of a stored license that no longer
// verifies.
const (
	ReasonMalformed       = "malformed"
	ReasonBadSignature    = "bad_signature"
	ReasonUntrustedRoot   = "untrusted_root"
	ReasonRollback        = "registry_rollback"
	ReasonUnknownKey      = "unknown_key"
	ReasonKeyWindow       = "key_window"
	ReasonRevoked         = "revoked"
	ReasonInvalidPayload  = "invalid_payload"
	ReasonExpired         = "expired"
	ReasonInstance        = "instance_mismatch"
	ReasonNoRegistry      = "no_registry"
	ReasonInvalidRegistry = "invalid_registry"
	// ReasonIssuedInFuture: the license was issued after the clock's now
	// (with ClockTolerance): the clock is behind, or the license is not
	// genuine.
	ReasonIssuedInFuture = "issued_in_future"
	// ReasonExtension: a grace extension for another license, or for a
	// license that needs none.
	ReasonExtension = "extension_mismatch"
	// ReasonReplaced: a license imported here before replaces this one.
	ReasonReplaced = "replaced"
)

// RefusedError is returned by Import when a document is refused.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "license refused: " + e.Reason }

// Seats are the privileged human users against the license's seats.
type Seats struct {
	// Entitled is the license's total_privileged_users; 0 without one.
	Entitled int
	// Used counts the enabled users that an active allow policy of an
	// active organization names, directly or through an active group.
	Used int
	// OverageSince is when Used first exceeded Entitled; nil when it does
	// not.
	OverageSince *time.Time
	// LimitedFrom is when premium modules are limited for the overage.
	LimitedFrom *time.Time
}

// Assets is the asset cap of the edition and the assets of the bastion.
type Assets struct {
	// Max is the license's max_assets; 0 is unlimited.
	Max int
	// Used counts every asset of every organization, active or disabled.
	Used int
	// OverageSince is when Used first exceeded Max; nil when it does not.
	OverageSince *time.Time
	// RefusedFrom is when adding assets is refused for the overage.
	RefusedFrom *time.Time
	// Ceiling is AssetGraceCeiling(Max): additions are refused once Used
	// reaches it, grace or not. 0 when there is no cap.
	Ceiling int
}

// AdditionsRefused reports whether adding an asset is refused at now: the
// grace of an overage is over, or the assets reached the grace ceiling.
func (a Assets) AdditionsRefused(now time.Time) bool {
	return (a.RefusedFrom != nil && !now.Before(*a.RefusedFrom)) || (a.Ceiling > 0 && a.Used >= a.Ceiling)
}

// State is the installation's license and what it entitles now.
type State struct {
	InstallationID uuid.UUID
	Status         string // StatusNone, StatusInvalid or a license.Status
	Reason         string // why a stored license is invalid
	Edition        license.Edition
	// Tier is the edition among the four (ADR-0098): Community unless a
	// license is valid now.
	Tier license.Edition
	// Features are the Enterprise features of the tier: none when Limited.
	Features []license.Feature
	Assets   Assets
	// ClockBehind is true when the clock is more than ClockTolerance
	// behind the latest time seen.
	ClockBehind bool
	// Contact is the daily contact with the Control Center (ADR-0162).
	Contact         Contact
	License         *license.Inspection
	RegistryVersion uint64
	ImportedAt      *time.Time
	ImportedBy      *uuid.UUID
	Seats           Seats
	// Modules are the premium modules entitled now: none when Limited.
	Modules []string
	// Limited says why premium modules are refused, "" when they are not.
	Limited string
}

// Opens reports whether the license opens the Enterprise feature now.
func (s State) Opens(f license.Feature) bool {
	return slices.Contains(s.Features, f)
}

// FeatureGateTTL is how long Opens reuses the features of one State.
//
// The edition gate runs before the permission check of every gated
// operation, and a State costs transactions in proportion to the number of
// organizations: without this, any signed-in user could keep the database
// busy with refused calls. The price is that a feature closes (license
// expired, clock moved back, overage grace over) or opens at most this
// long after the fact. An import or a removal on this process takes effect
// at once; on another replica, within the TTL. Nothing that decides a cap
// (AdmitAsset) or that reports the license (State) goes through it.
const FeatureGateTTL = 15 * time.Second

// gate is the features of the last State that Opens computed.
type gate struct {
	mu       sync.Mutex
	gen      uint64 // bumped by forget: a computation started before is not kept
	at       time.Time
	valid    bool
	features []license.Feature
	flight   chan struct{} // closed when the computation under way ends
}

// forget drops the cached features: the license changed.
func (s *Store) forget() {
	s.gate.mu.Lock()
	s.gate.gen++
	s.gate.valid = false
	s.gate.mu.Unlock()
}

// Opens reports whether the installation's license opens the Enterprise
// feature f now: the api.FeatureGate of the control plane (ADR-0098). The
// features are computed at most once per FeatureGateTTL, and concurrent
// callers share one computation.
func (s *Store) Opens(ctx context.Context, f license.Feature) (bool, error) {
	g := &s.gate
	for {
		g.mu.Lock()
		// A clock that moved back does not keep an entry alive.
		if age := s.now().Sub(g.at); g.valid && age >= 0 && age < FeatureGateTTL {
			open := slices.Contains(g.features, f)
			g.mu.Unlock()
			return open, nil
		}
		if wait := g.flight; wait != nil {
			g.mu.Unlock()
			select {
			case <-wait:
				// Read the result, or compute if that caller failed.
				continue
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		done := make(chan struct{})
		g.flight = done
		gen := g.gen
		g.mu.Unlock()

		st, err := s.State(ctx)

		g.mu.Lock()
		g.flight = nil
		if err == nil && gen == g.gen {
			g.at, g.valid, g.features = s.now(), true, st.Features
		}
		g.mu.Unlock()
		close(done)
		if err != nil {
			return false, err
		}
		return st.Opens(f), nil
	}
}

// Entitled reports whether the premium module may serve now.
func (s State) Entitled(module string) bool {
	return s.Limited == "" && slices.Contains(s.Modules, module)
}

// Store keeps the license in PostgreSQL.
type Store struct {
	db *store.DB
	// Root, when set, replaces the roots compiled into libs/go/license.
	// Tests only: a release trusts its compiled roots.
	Root ed25519.PublicKey
	now  func() time.Time
	gate gate
	// computed counts the State computations, for the tests.
	computed atomic.Int64
}

// New returns a Store.
func New(db *store.DB) *Store { return &Store{db: db, now: time.Now} }

type row struct {
	installationID  uuid.UUID
	license         []byte
	registry        []byte
	registryVersion int64
	importedAt      *time.Time
	importedBy      *uuid.UUID
	overageSince    *time.Time
	assetsSince     *time.Time
	clockSeenAt     *time.Time
	// Of the stored license's row in license_contacts (ADR-0162).
	answer    []byte
	extension []byte
}

const rowColumns = `installation_id, license, registry, registry_version, imported_at, imported_by, seat_overage_since,
	asset_overage_since, clock_seen_at, ` + contactColumns

// contactColumns read the stored license's row in license_contacts.
const contactColumns = `
	(SELECT c.answer FROM license_contacts c WHERE c.license_id = installation_license.license_id),
	(SELECT c.extension FROM license_contacts c WHERE c.license_id = installation_license.license_id)`

func scanRow(r pgx.Row) (row, error) {
	var x row
	err := r.Scan(&x.installationID, &x.license, &x.registry, &x.registryVersion, &x.importedAt, &x.importedBy, &x.overageSince,
		&x.assetsSince, &x.clockSeenAt, &x.answer, &x.extension)
	return x, err
}

func (s *Store) verifyRegistry(doc []byte, minVersion uint64) (*license.TrustRegistry, error) {
	if s.Root != nil {
		return license.VerifyRegistry(doc, s.Root, minVersion)
	}
	return license.VerifyTrustedRegistry(doc, minVersion)
}

// reason maps a verification error to a refusal reason.
func reason(err error) string {
	switch {
	case errors.Is(err, license.ErrUntrustedRoot):
		return ReasonUntrustedRoot
	case errors.Is(err, license.ErrRollback):
		return ReasonRollback
	case errors.Is(err, license.ErrBadSignature):
		return ReasonBadSignature
	case errors.Is(err, license.ErrUnknownKey):
		return ReasonUnknownKey
	case errors.Is(err, license.ErrKeyWindow):
		return ReasonKeyWindow
	case errors.Is(err, license.ErrRevoked):
		return ReasonRevoked
	case errors.Is(err, license.ErrInvalidPayload):
		return ReasonInvalidPayload
	default:
		return ReasonMalformed
	}
}

// verify checks the stored or imported documents at now.
func (s *Store) verify(r row, now time.Time) (*license.TrustRegistry, *license.Verified, string) {
	if r.registry == nil {
		return nil, nil, ReasonNoRegistry
	}
	reg, err := s.verifyRegistry(r.registry, uint64(max(r.registryVersion, 0)))
	if err != nil {
		if errors.Is(err, license.ErrRollback) || errors.Is(err, license.ErrUntrustedRoot) {
			return nil, nil, reason(err)
		}
		return nil, nil, ReasonInvalidRegistry
	}
	if r.license == nil {
		return reg, nil, ""
	}
	v, err := license.VerifyLicense(r.license, reg, now)
	if err != nil {
		return reg, nil, reason(err)
	}
	if v.Payload.InstanceBinding != "" && v.Payload.InstanceBinding != r.installationID.String() {
		return reg, nil, ReasonInstance
	}
	// A revocation the Control Center signed counts as one of the registry.
	if v.Payload.Connection == license.ConnectionConnected {
		if a := r.answerFor(reg, v.Payload); a != nil && a.Status == license.AnswerRevoked {
			return reg, nil, ReasonRevoked
		}
	}
	return reg, v, ""
}

// assetCapLock serializes the admissions of an asset: the count and the
// INSERT of one transaction never interleave with those of another.
const assetCapLock = "SELECT pg_advisory_xact_lock(hashtext('bastionos:asset-cap'))"

// AdmitAsset returns inventory.ErrAssetLimit when the assets exceed the
// edition's cap for more than AssetOverageGrace (ADR-0098), or reached
// AssetGraceCeiling (ADR-0106): only additions are refused, nothing that
// exists.
//
// It runs in tx, the transaction that adds the asset, and takes no other
// connection: a request that holds one connection and waits for a second
// exhausts the pool under concurrency. With a cap, the admissions are
// serialized until tx ends, so concurrent additions cannot pass the
// ceiling together. Without a cap (Community, Ultimate) nothing is locked
// or counted.
func (s *Store) AdmitAsset(ctx context.Context, tx pgx.Tx) error {
	r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1`))
	if err != nil {
		return err
	}
	if _, v, _ := s.verify(r, s.now()); v == nil || v.Payload.AssetCap() <= 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, assetCapLock); err != nil {
		return err
	}
	// Read again under the lock: the license may have changed meanwhile.
	if r, err = scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1`)); err != nil {
		return err
	}
	now := s.now()
	_, v, _ := s.verify(r, now)
	if v == nil || v.Payload.AssetCap() <= 0 {
		return nil
	}
	var used int
	if err := tx.QueryRow(ctx, `SELECT bastionos_license_asset_count()`).Scan(&used); err != nil {
		return err
	}
	a := evaluateAssets(v, used, r.assetsSince, now)
	if a.AdditionsRefused(now) {
		return inventory.ErrAssetLimit
	}
	// The start or the end of an overage is recorded as State does.
	if !sameTime(a.OverageSince, r.assetsSince) {
		_, err = tx.Exec(ctx, `UPDATE installation_license SET asset_overage_since = $1 WHERE id = 1`, a.OverageSince)
	}
	return err
}
