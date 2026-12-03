// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// ErrJumpInvalid is returned when a zone's jump account cannot be one
// (ADR-0040): it must be an account of an asset reached with SSH that is in
// no zone itself. It is also returned when an asset that is a zone's jump
// host is put in a zone: one hop only.
var ErrJumpInvalid = errors.New("the account cannot be a jump account")

// Zone groups assets reached through one jump host (EP-SSH-09, ADR-0040) or
// through one site connector (ADR-0042): one or the other.
type Zone struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	// JumpAccountID is the account the gateways sign in with on the jump
	// host; JumpAssetID, JumpAssetName and JumpUsername describe it. They
	// are zero for a zone reached through a connector.
	JumpAccountID uuid.UUID
	JumpAssetID   uuid.UUID
	JumpAssetName string
	JumpUsername  string
	// ConnectorID and ConnectorName are the site connector the gateways
	// reach the zone through; zero for a zone behind a jump host.
	ConnectorID   uuid.UUID
	ConnectorName string
	// Assets counts the assets of the zone.
	Assets    int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ZoneCreate describes a new zone: exactly one of JumpAccount and Connector
// is set.
type ZoneCreate struct {
	Name        string
	Description string
	JumpAccount uuid.UUID
	Connector   uuid.UUID
}

const zoneColumns = `z.id, z.org_id, z.name, z.description, z.jump_account_id, ac.asset_id, a.name, ac.username,
	z.connector_id, cn.name,
	(SELECT count(*) FROM assets m WHERE m.org_id = z.org_id AND m.zone_id = z.id), z.created_at, z.updated_at`

const zoneFrom = ` FROM zones z LEFT JOIN accounts ac ON ac.org_id = z.org_id AND ac.id = z.jump_account_id
	LEFT JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
	LEFT JOIN connectors cn ON cn.org_id = z.org_id AND cn.id = z.connector_id`

func scanZone(row pgx.CollectableRow) (Zone, error) {
	var z Zone
	var account, asset, connector *uuid.UUID
	var assetName, username, connectorName *string
	err := row.Scan(&z.ID, &z.OrgID, &z.Name, &z.Description, &account, &asset, &assetName, &username, &connector, &connectorName,
		&z.Assets, &z.CreatedAt, &z.UpdatedAt)
	if account != nil && asset != nil && assetName != nil && username != nil {
		z.JumpAccountID, z.JumpAssetID, z.JumpAssetName, z.JumpUsername = *account, *asset, *assetName, *username
	}
	if connector != nil && connectorName != nil {
		z.ConnectorID, z.ConnectorName = *connector, *connectorName
	}
	return z, err
}

func getZone(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Zone, error) {
	rows, err := tx.Query(ctx, "SELECT "+zoneColumns+zoneFrom+" WHERE z.org_id = $1 AND z.id = $2", org, id)
	if err != nil {
		return Zone{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanZone)
}

// checkJump checks, in tx, that account can be a jump account. Its asset is
// locked (FOR SHARE) so that it is not put in a zone meanwhile: UpdateAsset
// locks it FOR UPDATE before checking the other way.
func checkJump(ctx context.Context, tx pgx.Tx, org, account uuid.UUID) error {
	var zoned, ssh bool
	err := tx.QueryRow(ctx, `SELECT a.zone_id IS NOT NULL,
			EXISTS (SELECT 1 FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = 'ssh')
		FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2 FOR SHARE OF a`, org, account).Scan(&zoned, &ssh)
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrNotFound
	}
	if err != nil {
		return err
	}
	if zoned || !ssh {
		return ErrJumpInvalid
	}
	return nil
}

// CreateZoneTx creates a zone in tx, a transaction scoped to org.
func CreateZoneTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, c ZoneCreate) (Zone, error) {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.TrimSpace(c.Description)
	if !validName(c.Name, 200, true) || !validDescription(c.Description) ||
		(c.JumpAccount == uuid.Nil) == (c.Connector == uuid.Nil) {
		return Zone{}, iam.ErrInvalid
	}
	if c.JumpAccount != uuid.Nil {
		if err := checkJump(ctx, tx, org, c.JumpAccount); err != nil {
			return Zone{}, err
		}
	}
	id := newID()
	// A connector of another organization, or none, fails the foreign key.
	if _, err := tx.Exec(ctx, `INSERT INTO zones (id, org_id, name, description, jump_account_id, connector_id) VALUES ($1, $2, $3, $4, $5, $6)`,
		id, org, c.Name, c.Description, nilID(c.JumpAccount), nilID(c.Connector)); err != nil {
		return Zone{}, mapError(err)
	}
	z, err := getZone(ctx, tx, org, id)
	if err != nil {
		return Zone{}, mapError(err)
	}
	return z, changed(ctx, tx, org, "zone", "create", id, zoneWay(map[string]any{"name": z.Name}, z))
}

// CreateZone creates a zone in org.
func (s *Store) CreateZone(ctx context.Context, org uuid.UUID, c ZoneCreate) (Zone, error) {
	var z Zone
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		z, err = CreateZoneTx(ctx, tx, org, c)
		return err
	})
	return z, err
}

// GetZone returns one zone of org.
func (s *Store) GetZone(ctx context.Context, org, id uuid.UUID) (Zone, error) {
	var z Zone
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		z, err = getZone(ctx, tx, org, id)
		return err
	})
	return z, err
}

// ListZones returns one page of the zones of org in creation order; search
// matches a case-insensitive substring of the name.
func (s *Store) ListZones(ctx context.Context, org uuid.UUID, search string, p iam.Page) ([]Zone, string, error) {
	if len([]rune(search)) > 200 {
		return nil, "", iam.ErrInvalid
	}
	limit := limitOf(p)
	var out []Zone
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+zoneColumns+zoneFrom+`
			WHERE z.org_id = $1 AND z.id > $2 AND ($3 = '' OR strpos(lower(z.name), lower($3)) > 0)
			ORDER BY z.id LIMIT $4`, org, p.After, search, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanZone)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(z Zone) uuid.UUID { return z.ID })
	return out, next, nil
}

// ZoneUpdate holds the fields to change; nil fields are kept. JumpAccount
// and Connector replace one another: at most one is given.
type ZoneUpdate struct {
	Name        *string
	Description *string
	JumpAccount *uuid.UUID
	Connector   *uuid.UUID
}

// nilID is id for a nullable column: nil when it is zero.
func nilID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// zoneWay adds to extra the way a zone is reached, for its audit event.
func zoneWay(extra map[string]any, z Zone) map[string]any {
	if z.ConnectorID != uuid.Nil {
		extra["connector_id"] = z.ConnectorID.String()
	} else {
		extra["jump_account_id"] = z.JumpAccountID.String()
	}
	return extra
}

// UpdateZone changes a zone. A new jump account or connector applies to the
// next connections; open ones keep the way they went through.
func (s *Store) UpdateZone(ctx context.Context, org, id uuid.UUID, up ZoneUpdate) (Zone, error) {
	if up == (ZoneUpdate{}) {
		return Zone{}, iam.ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !validName(v, 200, true) {
			return Zone{}, iam.ErrInvalid
		}
		up.Name = &v
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Zone{}, iam.ErrInvalid
		}
		up.Description = &v
	}
	if up.JumpAccount != nil && *up.JumpAccount == uuid.Nil || up.Connector != nil && *up.Connector == uuid.Nil ||
		up.JumpAccount != nil && up.Connector != nil {
		return Zone{}, iam.ErrInvalid
	}
	var z Zone
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT true FROM zones WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&locked); err != nil {
			return err
		}
		if up.JumpAccount != nil {
			if err := checkJump(ctx, tx, org, *up.JumpAccount); err != nil {
				return err
			}
		}
		way := up.JumpAccount != nil || up.Connector != nil
		if _, err := tx.Exec(ctx, `UPDATE zones SET name = COALESCE($3, name), description = COALESCE($4, description),
				jump_account_id = CASE WHEN $5::boolean THEN $6::uuid ELSE jump_account_id END,
				connector_id = CASE WHEN $5::boolean THEN $7::uuid ELSE connector_id END, updated_at = $8
			WHERE org_id = $1 AND id = $2`, org, id, up.Name, up.Description, way, up.JumpAccount, up.Connector, now()); err != nil {
			return err
		}
		var err error
		if z, err = getZone(ctx, tx, org, id); err != nil {
			return err
		}
		extra := map[string]any{"fields": zoneFields(up)}
		if way {
			zoneWay(extra, z)
		}
		return changed(ctx, tx, org, "zone", "update", id, extra)
	})
	return z, err
}

func zoneFields(up ZoneUpdate) []string {
	out := []string{}
	if up.Name != nil {
		out = append(out, "name")
	}
	if up.Description != nil {
		out = append(out, "description")
	}
	if up.JumpAccount != nil {
		out = append(out, "jump_account_id")
	}
	if up.Connector != nil {
		out = append(out, "connector_id")
	}
	return out
}

// DeleteZone deletes a zone that has no assets (ErrNotEmpty otherwise).
func (s *Store) DeleteZone(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "SELECT name FROM zones WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&name); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM assets WHERE org_id = $1 AND zone_id = $2)", org, id).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrNotEmpty
		}
		if err := changed(ctx, tx, org, "zone", "delete", id, map[string]any{"name": name}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM zones WHERE org_id = $1 AND id = $2", org, id); err != nil {
			if errors.Is(mapError(err), iam.ErrNotFound) { // an asset was put in it meanwhile
				return ErrNotEmpty
			}
			return err
		}
		return nil
	})
}

// checkZoned checks, in tx, that asset (locked by the caller) can be put in
// a zone: it is no zone's jump host.
func checkZoned(ctx context.Context, tx pgx.Tx, org, asset uuid.UUID) error {
	var jump bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zones z JOIN accounts ac ON ac.org_id = z.org_id AND ac.id = z.jump_account_id
		WHERE z.org_id = $1 AND ac.asset_id = $2)`, org, asset).Scan(&jump); err != nil {
		return err
	}
	if jump {
		return ErrJumpInvalid
	}
	return nil
}
