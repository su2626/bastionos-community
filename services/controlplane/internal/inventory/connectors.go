// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Site connectors (ADR-0042): programs at a customer's site that dial out
// to the central SSH gateway, through which the gateway reaches the assets
// of a zone.

// ConnectorTokenPrefix starts every connector token.
const ConnectorTokenPrefix = "bcn_"

// ConnectorSeenFor is how long after a gateway's last report a connector
// counts as connected: three reports.
const ConnectorSeenFor = 90 * time.Second

var (
	// ErrConnectorToken is returned for a token that names no active
	// connector.
	ErrConnectorToken = errors.New("unknown connector token")
	// ErrConnectorKey is returned when a connector presents another host
	// key than the one trusted on its first link.
	ErrConnectorKey = errors.New("the connector's host key changed")
)

// Connector is a site connector.
type Connector struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	// HostKey is the connector's SSH host key trusted on first use
	// (authorized_keys format); "" before its first link.
	HostKey string
	// SeenAt, SeenInstance and SeenAddress are what a gateway last
	// reported: when, which replica holds a link, and from which address
	// the connector dialled.
	SeenAt       *time.Time
	SeenInstance string
	SeenAddress  string
	// Zones counts the zones reached through the connector.
	Zones     int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Connected reports whether a gateway reported the connector lately.
func (c Connector) Connected(now time.Time) bool {
	return c.Status == iam.StatusActive && c.SeenAt != nil && now.Sub(*c.SeenAt) < ConnectorSeenFor
}

const connectorColumns = `c.id, c.org_id, c.name, c.description, c.status, coalesce(c.host_key, ''), c.seen_at,
	coalesce(c.seen_instance, ''), coalesce(c.seen_address, ''),
	(SELECT count(*) FROM zones z WHERE z.org_id = c.org_id AND z.connector_id = c.id), c.created_at, c.updated_at`

func scanConnector(row pgx.CollectableRow) (Connector, error) {
	var c Connector
	err := row.Scan(&c.ID, &c.OrgID, &c.Name, &c.Description, &c.Status, &c.HostKey, &c.SeenAt, &c.SeenInstance, &c.SeenAddress,
		&c.Zones, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

func getConnector(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Connector, error) {
	rows, err := tx.Query(ctx, "SELECT "+connectorColumns+" FROM connectors c WHERE c.org_id = $1 AND c.id = $2", org, id)
	if err != nil {
		return Connector{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanConnector)
}

// newConnectorToken makes a token for a connector of org and returns it
// with the hash that is stored. The organization is part of the token, so
// that it is looked up under that organization's row-level security.
func newConnectorToken(org uuid.UUID) (string, []byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256(secret)
	return ConnectorTokenPrefix + base64.RawURLEncoding.EncodeToString(append(org[:], secret...)), digest[:], nil
}

// CreateConnector creates an active connector and returns it with its
// token, which is not stored and cannot be shown again.
func (s *Store) CreateConnector(ctx context.Context, org uuid.UUID, name, description string) (Connector, string, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if !validName(name, 200, true) || !validDescription(description) {
		return Connector{}, "", iam.ErrInvalid
	}
	token, hash, err := newConnectorToken(org)
	if err != nil {
		return Connector{}, "", err
	}
	var c Connector
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		id := newID()
		if _, err := tx.Exec(ctx, "INSERT INTO connectors (id, org_id, name, description, token_hash) VALUES ($1, $2, $3, $4, $5)",
			id, org, name, description, hash); err != nil {
			return mapError(err)
		}
		var err error
		if c, err = getConnector(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "connector", "create", id, map[string]any{"name": c.Name})
	})
	if err != nil {
		return Connector{}, "", err
	}
	return c, token, nil
}

// GetConnector returns one connector of org.
func (s *Store) GetConnector(ctx context.Context, org, id uuid.UUID) (Connector, error) {
	var c Connector
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		c, err = getConnector(ctx, tx, org, id)
		return err
	})
	return c, err
}

// ListConnectors returns one page of the connectors of org in creation
// order; search matches a case-insensitive substring of the name.
func (s *Store) ListConnectors(ctx context.Context, org uuid.UUID, search string, p iam.Page) ([]Connector, string, error) {
	if len([]rune(search)) > 200 {
		return nil, "", iam.ErrInvalid
	}
	limit := limitOf(p)
	var out []Connector
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+connectorColumns+` FROM connectors c
			WHERE c.org_id = $1 AND c.id > $2 AND ($3 = '' OR strpos(lower(c.name), lower($3)) > 0)
			ORDER BY c.id LIMIT $4`, org, p.After, search, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanConnector)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(c Connector) uuid.UUID { return c.ID })
	return out, next, nil
}

// ConnectorUpdate holds the fields to change; nil fields are kept.
// ForgetHostKey clears the trusted host key: the next link trusts the key
// it presents (a reinstalled connector).
type ConnectorUpdate struct {
	Name          *string
	Description   *string
	Status        *string
	ForgetHostKey bool
}

// UpdateConnector changes a connector. A disabled connector's links are
// dropped by the gateways at their next report.
func (s *Store) UpdateConnector(ctx context.Context, org, id uuid.UUID, up ConnectorUpdate) (Connector, error) {
	if up == (ConnectorUpdate{}) {
		return Connector{}, iam.ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !validName(v, 200, true) {
			return Connector{}, iam.ErrInvalid
		}
		up.Name = &v
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Connector{}, iam.ErrInvalid
		}
		up.Description = &v
	}
	if up.Status != nil && !validStatus(*up.Status) {
		return Connector{}, iam.ErrInvalid
	}
	var c Connector
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE connectors SET name = COALESCE($3, name), description = COALESCE($4, description),
				status = COALESCE($5, status), host_key = CASE WHEN $6::boolean THEN NULL ELSE host_key END, updated_at = $7
			WHERE org_id = $1 AND id = $2`, org, id, up.Name, up.Description, up.Status, up.ForgetHostKey, now())
		if err != nil {
			return mapError(err)
		}
		if tag.RowsAffected() == 0 {
			return iam.ErrNotFound
		}
		if c, err = getConnector(ctx, tx, org, id); err != nil {
			return err
		}
		fields := []string{}
		for _, f := range []struct {
			name string
			set  bool
		}{{"name", up.Name != nil}, {"description", up.Description != nil}, {"status", up.Status != nil}, {"host_key", up.ForgetHostKey}} {
			if f.set {
				fields = append(fields, f.name)
			}
		}
		extra := map[string]any{"fields": fields}
		if up.Status != nil {
			extra["status"] = *up.Status
		}
		return changed(ctx, tx, org, "connector", "update", id, extra)
	})
	return c, err
}

// NewConnectorToken replaces the token of a connector and returns the new
// one, shown once. Links opened with the previous token are dropped by the
// gateways at their next report.
func (s *Store) NewConnectorToken(ctx context.Context, org, id uuid.UUID) (string, error) {
	token, hash, err := newConnectorToken(org)
	if err != nil {
		return "", err
	}
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE connectors SET token_hash = $3, token_version = token_version + 1, updated_at = $4
			WHERE org_id = $1 AND id = $2`, org, id, hash, now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return iam.ErrNotFound
		}
		return changed(ctx, tx, org, "connector", "token.replace", id, nil)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// DeleteConnector deletes a connector that no zone and no connection
// refers to (ErrInUse otherwise: it can only be disabled).
func (s *Store) DeleteConnector(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "SELECT name FROM connectors WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&name); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zones WHERE org_id = $1 AND connector_id = $2)
			OR EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND connector_id = $2)`, org, id).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrInUse
		}
		if err := changed(ctx, tx, org, "connector", "delete", id, map[string]any{"name": name}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM connectors WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return inUse(err)
		}
		return nil
	})
}

// ConnectorLink is what a gateway learns of the connector that presented a
// token.
type ConnectorLink struct {
	ID           uuid.UUID
	Org          uuid.UUID
	Name         string
	TokenVersion int
	// HostKey is the key the connector must present; "" on its first link.
	HostKey string
}

func parseConnectorToken(token string) (uuid.UUID, []byte, bool) {
	rest, ok := strings.CutPrefix(token, ConnectorTokenPrefix)
	if !ok {
		return uuid.Nil, nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) != 16+32 {
		return uuid.Nil, nil, false
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return uuid.Nil, nil, false
	}
	digest := sha256.Sum256(raw[16:])
	return org, digest[:], true
}

// AttachConnector names the active connector that token belongs to
// (ErrConnectorToken otherwise), for a gateway that received a link.
func (s *Store) AttachConnector(ctx context.Context, token string) (ConnectorLink, error) {
	org, hash, ok := parseConnectorToken(token)
	if !ok {
		return ConnectorLink{}, ErrConnectorToken
	}
	l := ConnectorLink{Org: org}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id, name, token_version, coalesce(host_key, '') FROM connectors
			WHERE org_id = $1 AND token_hash = $2 AND status = 'active'`, org, hash).Scan(&l.ID, &l.Name, &l.TokenVersion, &l.HostKey)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnectorLink{}, ErrConnectorToken
	}
	return l, err
}

// TrustConnectorKey checks the host key a connector presented to gateway.
// The first key seen is trusted, and audited; afterwards only that key is
// accepted, and another one is refused (ErrConnectorKey) and audited.
func (s *Store) TrustConnectorKey(ctx context.Context, org, id uuid.UUID, gateway, key, address string) error {
	if key == "" || len(key) > 8192 || strings.ContainsAny(key, "\r\n\x00") {
		return iam.ErrInvalid
	}
	var mismatch bool
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var known *string
		if err := tx.QueryRow(ctx, "SELECT host_key FROM connectors WHERE org_id = $1 AND id = $2 AND status = 'active' FOR UPDATE",
			org, id).Scan(&known); err != nil {
			return err
		}
		ev := audit.Event{Schema: audit.AdminChange, Org: org, Actor: &audit.Actor{Type: audit.ActorSystem, Display: gateway},
			Target: map[string]string{"connector_id": id.String()}, Outcome: audit.Success}
		switch {
		case known != nil && *known == key:
			return nil
		case known != nil:
			mismatch = true
			ev.Outcome = audit.Failure
			ev.Data = audit.Change("connector", "host_key.refused", id, map[string]any{"source_ip": address})
			return audit.Append(ctx, tx, ev)
		}
		if _, err := tx.Exec(ctx, "UPDATE connectors SET host_key = $3 WHERE org_id = $1 AND id = $2", org, id, key); err != nil {
			return err
		}
		ev.Data = audit.Change("connector", "host_key.trusted", id, map[string]any{"source_ip": address})
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return err
	}
	if mismatch {
		return ErrConnectorKey
	}
	return nil
}

// ConnectorSeen is a link a gateway holds.
type ConnectorSeen struct {
	Org          uuid.UUID
	ID           uuid.UUID
	TokenVersion int
	Address      string
}

// ConnectorsSeen records the links a gateway replica holds, and returns
// those it must drop: their connector is disabled, deleted, or was given a
// new token since the link was opened.
func (s *Store) ConnectorsSeen(ctx context.Context, instance string, links []ConnectorSeen) ([]ConnectorSeen, error) {
	var drop []ConnectorSeen
	at := now()
	for _, l := range links {
		var kept bool
		err := s.db.InOrg(ctx, l.Org, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE connectors SET seen_at = $4, seen_instance = NULLIF($5, ''), seen_address = NULLIF($6, '')
				WHERE org_id = $1 AND id = $2 AND token_version = $3 AND status = 'active'`,
				l.Org, l.ID, l.TokenVersion, at, instance, l.Address)
			kept = err == nil && tag.RowsAffected() == 1
			return err
		})
		if err != nil {
			return nil, mapError(err)
		}
		if !kept {
			drop = append(drop, l)
		}
	}
	return drop, nil
}
