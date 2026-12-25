// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/usagereport"
)

// The daily contact with the Control Center (ADR-0162). A connected license
// learns there that it is revoked, and closes the Enterprise functions
// after license.ContactGrace without a contact, exactly as an expired one
// does. An isolated license, or one issued before the mode existed, never
// closes for want of contact. Everything is kept in the database, so that a
// cluster has one contact and one grace period.

// ContactOverdueAfter is how long without a contact before the console
// warns the administrators: two daily contacts missed.
const ContactOverdueAfter = 48 * time.Hour

// Contact is the state of a connected license's daily contact.
type Contact struct {
	// Mode is the license's, unset for one issued before the field.
	Mode license.Connection
	// LastAt is the date of the last signed status received; nil before
	// the first contact. Connected licenses only, as what follows.
	LastAt *time.Time
	// ClosesAt is when the Enterprise functions close without another
	// contact.
	ClosesAt *time.Time
	// ExtendedUntil is the end of the grace extension imported, if any.
	ExtendedUntil *time.Time
	// Overdue is true past ContactOverdueAfter without a contact.
	Overdue bool
	// ReplacedAt is the start of the newer license that replaces this one,
	// when the Control Center said so.
	ReplacedAt *time.Time
	// Limit is why the Enterprise functions are closed, LimitContact or
	// LimitReplaced, once ClosesAt has passed.
	Limit string
}

// answerFor returns the stored answer about license p, or nil: none, or one
// that does not verify or concerns another license.
func (r row) answerFor(reg *license.TrustRegistry, p license.Payload) *license.Answer {
	if r.answer == nil {
		return nil
	}
	a, err := license.VerifyAnswer(r.answer, reg)
	if err != nil || a.LicenseID != p.LicenseID || a.InstallationID != r.installationID.String() {
		return nil
	}
	return a
}

// extensionFor is answerFor for the stored grace extension.
func (r row) extensionFor(reg *license.TrustRegistry, p license.Payload) *license.Extension {
	if r.extension == nil {
		return nil
	}
	e, err := license.VerifyExtension(r.extension, reg)
	if err != nil || e.LicenseID != p.LicenseID || e.InstallationID != r.installationID.String() {
		return nil
	}
	return e
}

// contact evaluates the daily contact of a verified license at now.
func (r row) contact(reg *license.TrustRegistry, v *license.Verified, now time.Time) Contact {
	p := v.Payload
	c := Contact{Mode: p.Connection}
	if p.Connection != license.ConnectionConnected {
		return c
	}
	// Before the first contact the grace runs from the start of the
	// license, which is signed: a database restored to before the import, or
	// another import, does not start it again.
	from := p.IssuedAt
	if p.NotBefore.After(from) {
		from = p.NotBefore
	}
	a := r.answerFor(reg, p)
	if a != nil {
		at := a.IssuedAt
		c.LastAt, from = &at, at
	}
	closes := from.Add(license.ContactGrace)
	if e := r.extensionFor(reg, p); e != nil {
		until := e.Until
		c.ExtendedUntil = &until
		if until.After(closes) {
			closes = until
		}
	}
	limit := LimitContact
	if a != nil && a.SupersededAt != nil {
		// No contact nor extension keeps a replaced license open for longer.
		at := *a.SupersededAt
		c.ReplacedAt = &at
		if stops := at.Add(license.ReplacementGrace); !stops.After(closes) || !now.Before(stops) {
			closes, limit = stops, LimitReplaced
		}
	}
	c.ClosesAt = &closes
	c.Overdue = now.After(from.Add(ContactOverdueAfter))
	if !now.Before(closes) {
		c.Limit = limit
	}
	return c
}

// markReplaced records that p, in force from its start, replaces the licenses
// it signs in Supersedes: importing one of them again is refused.
func markReplaced(ctx context.Context, tx pgx.Tx, p license.Payload) error {
	from := p.IssuedAt
	if p.NotBefore.After(from) {
		from = p.NotBefore
	}
	for _, id := range p.Supersedes {
		if id == p.LicenseID {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO license_contacts (license_id, replaced_at) VALUES ($1, $2)
				ON CONFLICT (license_id) DO UPDATE SET replaced_at = LEAST(license_contacts.replaced_at, EXCLUDED.replaced_at)`, id, from); err != nil {
			return err
		}
	}
	return nil
}

// DailyReport is the report sent to the Control Center once a day, or nil
// when nothing is to be sent: no Enterprise license, or an isolated one,
// whose report is exported by hand. A connected license adds the registry
// version it holds, so that a newer registry comes with the answer.
func (s *Store) DailyReport(ctx context.Context, version string) (*usagereport.Report, error) {
	rep, st, err := s.usageReport(ctx, version)
	if err != nil || rep == nil {
		return nil, err
	}
	switch st.Contact.Mode {
	case license.ConnectionIsolated:
		return nil, nil
	case license.ConnectionConnected:
		rep.RegistryVersion = st.RegistryVersion
	}
	return rep, nil
}

// FirstContactDue returns the ID of the stored license when it is a
// connected one that the Control Center never answered about, or "".
func (s *Store) FirstContactDue(ctx context.Context) string {
	st, err := s.State(ctx)
	if err != nil || st.Contact.Mode != license.ConnectionConnected || st.Contact.LastAt != nil || st.License == nil {
		return ""
	}
	return st.License.LicenseID
}

// RecordContact verifies the Control Center's answer to rep and keeps it:
// the grace period runs from the date it signs, and a revocation applies at
// once. An answer that is not signed by a published key, is about another
// license or installation, has expired, or is older than the last one
// accepted, is refused and counts for nothing.
func (s *Store) RecordContact(ctx context.Context, rep *usagereport.Report, ans usagereport.Answer) error {
	if ans.Signed == "" {
		return errors.New("the answer carries no signed license status")
	}
	now := s.now()
	err := s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		if string(r.license) != rep.License {
			return errors.New("the license changed since the report was sent")
		}
		reg, v, why := s.verify(r, now)
		if v == nil {
			return fmt.Errorf("the stored license no longer verifies: %s", why)
		}
		newer := false
		if ans.Registry != "" {
			next, err := s.verifyRegistry([]byte(ans.Registry), reg.Version)
			if err != nil {
				return fmt.Errorf("the trust registry in the answer: %w", err)
			}
			newer = next.Version > reg.Version
			if newer {
				reg = next
			}
		}
		a, err := license.VerifyAnswer([]byte(ans.Signed), reg)
		if err != nil {
			return fmt.Errorf("the license status in the answer: %w", err)
		}
		if a.LicenseID != v.Payload.LicenseID || a.InstallationID != r.installationID.String() {
			return errors.New("the license status in the answer is about another license")
		}
		if a.IssuedAt.After(now.Add(ClockTolerance)) {
			return errors.New("the license status in the answer is dated in the future: check this server's clock")
		}
		if now.After(a.ExpiresAt) {
			return errors.New("the license status in the answer has expired: check this server's clock")
		}
		if last := r.answerFor(reg, v.Payload); last != nil && a.IssuedAt.Before(last.IssuedAt) {
			return errors.New("the license status in the answer is older than the last one accepted")
		}
		if newer {
			if _, err := tx.Exec(ctx, `UPDATE installation_license SET registry = $1, registry_version = $2, updated_at = $3 WHERE id = 1`,
				[]byte(ans.Registry), int64(min(reg.Version, uint64(1<<62))), now); err != nil { //nolint:gosec // bounded
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO license_contacts (license_id, answer) VALUES ($1, $2)
				ON CONFLICT (license_id) DO UPDATE SET answer = EXCLUDED.answer`, a.LicenseID, []byte(ans.Signed)); err != nil {
			return err
		}
		if a.Status != license.AnswerRevoked {
			return nil
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"license_id": a.LicenseID},
			Data:   audit.Change("license", "revoke", a.LicenseID, map[string]any{"issued_at": a.IssuedAt.UTC().Format(time.RFC3339)}),
		})
	})
	s.forget()
	return err
}

// importExtension keeps a grace extension for the stored license, with the
// trust registry it may come with. It is audited as a license change.
func (s *Store) importExtension(ctx context.Context, doc, registryDoc []byte) error {
	now := s.now()
	return s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM installation_license WHERE id = 1 FOR UPDATE`))
		if err != nil {
			return err
		}
		if registryDoc != nil {
			r.registry = registryDoc
		}
		reg, v, why := s.verify(r, now)
		if why != "" {
			return &RefusedError{Reason: why}
		}
		if v == nil {
			return &RefusedError{Reason: ReasonExtension}
		}
		e, err := license.VerifyExtension(doc, reg)
		if err != nil {
			return &RefusedError{Reason: reason(err)}
		}
		if v.Payload.Connection != license.ConnectionConnected || e.LicenseID != v.Payload.LicenseID ||
			e.InstallationID != r.installationID.String() {
			return &RefusedError{Reason: ReasonExtension}
		}
		if !e.Until.After(now) {
			return &RefusedError{Reason: ReasonExpired}
		}
		if registryDoc != nil {
			version := max(int64(min(reg.Version, uint64(1<<62))), r.registryVersion) //nolint:gosec // bounded above
			if _, err := tx.Exec(ctx, `UPDATE installation_license SET registry = $1, registry_version = $2, updated_at = $3 WHERE id = 1`,
				r.registry, version, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO license_contacts (license_id, extension) VALUES ($1, $2)
				ON CONFLICT (license_id) DO UPDATE SET extension = EXCLUDED.extension`, e.LicenseID, doc); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
			Target: map[string]string{"license_id": e.LicenseID},
			Data:   audit.Change("license", "extend_grace", e.LicenseID, map[string]any{"until": e.Until.UTC().Format(time.RFC3339)}),
		})
	})
}
