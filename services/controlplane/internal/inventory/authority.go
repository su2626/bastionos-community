// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// CertificateProtocols are the protocols whose servers accept the client
// certificates of certificate accounts (ADR-0090).
var CertificateProtocols = []string{"postgresql", "mysql", "mongodb", "redis"}

// TakesCertificates tells whether a's servers can sign in certificate
// accounts: it has one of CertificateProtocols.
func (a Asset) TakesCertificates() bool {
	for _, p := range a.Protocols {
		if slices.Contains(CertificateProtocols, p.Name) {
			return true
		}
	}
	return false
}

// AuthorityChanged runs fn with the asset locked (iam.ErrNotFound when the
// organization has no such asset), giving it the fingerprint of the
// asset's client certificate authority (ADR-0091) as the audit log last
// recorded it ("" for none). fn talks to OpenBao and returns the
// fingerprint of the authority there now ("" for none). When the two
// differ, the change is recorded, in the same transaction as the new
// fingerprint: "delete_client_ca" for the authority that went,
// "create_client_ca" for the one that came, with recovered set when
// OpenBao had changed before this call (fn reports whether it changed
// OpenBao itself). So an OpenBao change whose record was lost, the commit
// failing after OpenBao answered, is recorded by the next call. The lock
// keeps two administrators from racing on one asset.
func (s *Store) AuthorityChanged(ctx context.Context, org, asset uuid.UUID, fn func(recorded string) (now string, did bool, err error)) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var name string
		var recorded *string
		if err := tx.QueryRow(ctx, "SELECT name, client_ca_sha256 FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, asset).Scan(&name, &recorded); err != nil {
			return err
		}
		was := ""
		if recorded != nil {
			was = *recorded
		}
		now, did, err := fn(was)
		if err != nil || now == was {
			return err
		}
		var evs []audit.Event
		record := func(action, sum string, recovered bool) {
			evs = append(evs, audit.Event{
				Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
				Target: map[string]string{"asset_id": asset.String()},
				Data:   audit.Change("asset", action, asset, map[string]any{"name": name, "sha256": sum, "recovered": recovered}),
			})
		}
		if was != "" {
			record("delete_client_ca", was, !did || now != "")
		}
		if now != "" {
			record("create_client_ca", now, !did)
		}
		var next *string
		if now != "" {
			next = &now
		}
		if _, err := tx.Exec(ctx, "UPDATE assets SET client_ca_sha256 = $3 WHERE org_id = $1 AND id = $2", org, asset, next); err != nil {
			return err
		}
		return audit.AppendAll(ctx, tx, evs)
	})
}

// SSHAuthorityCreated records that the organization's SSH certificate
// authority was created in OpenBao (ADR-0120), with its fingerprint.
func (s *Store) SSHAuthorityCreated(ctx context.Context, org uuid.UUID, fingerprint string) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return changed(ctx, tx, org, "organization", "create_ssh_ca", org, map[string]any{"sha256": fingerprint})
	})
}
