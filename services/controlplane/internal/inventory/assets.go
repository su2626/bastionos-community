// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Asset is a target: a host, network device or database reached at one
// address with one or more protocols.
type Asset struct {
	ID       uuid.UUID
	OrgID    uuid.UUID
	Name     string
	Address  string
	Platform string
	NodeID   uuid.UUID // uuid.Nil when the asset is in no node
	// ZoneID is the zone the asset is reached through (ADR-0040);
	// uuid.Nil when the gateways reach it directly.
	ZoneID      uuid.UUID
	Description string
	Status      string
	Protocols   []Protocol
	Tags        []string // sorted, without duplicates
	// ActiveAccounts counts the asset's active accounts.
	ActiveAccounts int
	// SSHHostKey is the SSH host key trusted on first use (authorized_keys
	// line), RDPCertificate the SHA-256 fingerprint of the RDP certificate
	// trusted on first use (ADR-0083); "" before the first connection.
	SSHHostKey     string
	RDPCertificate string
	// SQLServerCertificate is that of the SQL Server (ADR-0105).
	SQLServerCertificate string
	// RDPCertificateCheck is how the RDP certificate is checked
	// (ADR-0135): first_use, pinned or authority; RDPCertificateCA the
	// authorities (PEM) and RDPCertificateName the name checked with
	// authority, "" for the system's and the address's host.
	RDPCertificateCheck string
	RDPCertificateCA    string
	RDPCertificateName  string
	// Web is how the asset's web interface is opened (ADR-0125), nil
	// when it does not offer the web protocol; WebCertificate is the
	// public key of its certificate trusted on first use.
	Web            *WebSettings
	WebCertificate string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// AssetCreate describes a new asset. No protocols selects the platform's
// defaults.
type AssetCreate struct {
	Name        string
	Address     string
	Platform    string
	NodeID      uuid.UUID
	ZoneID      uuid.UUID
	Description string
	Protocols   []Protocol
	Tags        []string
	// Web is how a web asset is opened (ADR-0125); nil takes the
	// defaults when the asset offers the web protocol.
	Web *WebSettings
}

const assetColumns = `a.id, a.org_id, a.name, a.address, a.platform,
	coalesce(a.node_id, '00000000-0000-0000-0000-000000000000'), a.description, a.status, a.created_at, a.updated_at,
	coalesce((SELECT array_agg(p.protocol ORDER BY p.protocol) FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id), '{}'),
	coalesce((SELECT array_agg(p.port ORDER BY p.protocol) FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id), '{}'),
	(SELECT count(*) FROM accounts c WHERE c.org_id = a.org_id AND c.asset_id = a.id AND c.status = 'active'),
	a.tags, coalesce(a.zone_id, '00000000-0000-0000-0000-000000000000'),
	coalesce(a.ssh_host_key, ''), coalesce(a.rdp_certificate, ''), coalesce(a.sqlserver_certificate, ''),
	a.web_settings, coalesce(a.web_certificate, ''),
	a.rdp_certificate_check, coalesce(a.rdp_certificate_ca, ''), coalesce(a.rdp_certificate_name, '')`

func scanAsset(row pgx.CollectableRow) (Asset, error) {
	var a Asset
	var names []string
	var ports []int32
	var web []byte
	err := row.Scan(&a.ID, &a.OrgID, &a.Name, &a.Address, &a.Platform, &a.NodeID, &a.Description, &a.Status,
		&a.CreatedAt, &a.UpdatedAt, &names, &ports, &a.ActiveAccounts, &a.Tags, &a.ZoneID,
		&a.SSHHostKey, &a.RDPCertificate, &a.SQLServerCertificate, &web, &a.WebCertificate,
		&a.RDPCertificateCheck, &a.RDPCertificateCA, &a.RDPCertificateName)
	a.Web = scanWeb(web)
	for i := range names {
		a.Protocols = append(a.Protocols, Protocol{Name: names[i], Port: int(ports[i])})
	}
	return a, err
}

// AssetTx reads one asset of org in tx, a transaction scoped to org.
func AssetTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Asset, error) {
	return getAsset(ctx, tx, org, id)
}

func getAsset(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Asset, error) {
	rows, err := tx.Query(ctx, "SELECT "+assetColumns+" FROM assets a WHERE a.org_id = $1 AND a.id = $2", org, id)
	if err != nil {
		return Asset{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanAsset)
}

func setProtocols(ctx context.Context, tx pgx.Tx, org, asset uuid.UUID, ps []Protocol) error {
	if _, err := tx.Exec(ctx, "DELETE FROM asset_protocols WHERE org_id = $1 AND asset_id = $2", org, asset); err != nil {
		return err
	}
	for _, p := range ps {
		if _, err := tx.Exec(ctx, "INSERT INTO asset_protocols (org_id, asset_id, protocol, port) VALUES ($1, $2, $3, $4)",
			org, asset, p.Name, p.Port); err != nil {
			return err
		}
	}
	return nil
}

func protocolNames(ps []Protocol) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Name)
	}
	slices.Sort(out)
	return out
}

// CreateAssetTx creates an active asset in tx, a transaction scoped to org.
func CreateAssetTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, c AssetCreate) (Asset, error) {
	return createAssetTx(ctx, tx, org, c, nil)
}

// createAssetTx creates an asset and records it with the fields of more.
func createAssetTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, c AssetCreate, more map[string]any) (Asset, error) {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.TrimSpace(c.Description)
	address, ok := normalizeAddress(c.Address)
	platform, known := PlatformByID(c.Platform)
	tags, tagsOK := normalizeTags(c.Tags)
	if !ok || !known || !tagsOK || !validName(c.Name, 200, true) || !validDescription(c.Description) {
		return Asset{}, iam.ErrInvalid
	}
	protocols, ok := platform.protocols(c.Protocols)
	if !ok {
		return Asset{}, iam.ErrInvalid
	}
	web, _, ok := webColumn(protocols, c.Web, nil)
	if !ok {
		return Asset{}, iam.ErrInvalid
	}
	id := newID()
	if _, err := tx.Exec(ctx, `INSERT INTO assets (id, org_id, name, address, platform, node_id, description, tags, zone_id, web_settings)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, id, org, c.Name, address, platform.ID, nullID(c.NodeID), c.Description, tags,
		nullID(c.ZoneID), web); err != nil {
		return Asset{}, mapError(err)
	}
	if err := setProtocols(ctx, tx, org, id, protocols); err != nil {
		return Asset{}, mapError(err)
	}
	a, err := getAsset(ctx, tx, org, id)
	if err != nil {
		return Asset{}, mapError(err)
	}
	extra := map[string]any{"name": a.Name, "address": a.Address, "platform": a.Platform, "protocols": protocolNames(a.Protocols), "tags": a.Tags}
	if a.ZoneID != uuid.Nil {
		extra["zone_id"] = a.ZoneID.String()
	}
	for k, v := range more {
		extra[k] = v
	}
	return a, changed(ctx, tx, org, "asset", "create", id, extra)
}

// CreateAsset creates an active asset in org.
func (s *Store) CreateAsset(ctx context.Context, org uuid.UUID, c AssetCreate) (Asset, error) {
	var a Asset
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		a, err = CreateAssetTx(ctx, tx, org, c)
		return err
	})
	return a, err
}

// GetAsset returns one asset of org.
func (s *Store) GetAsset(ctx context.Context, org, id uuid.UUID) (Asset, error) {
	var a Asset
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		a, err = getAsset(ctx, tx, org, id)
		return err
	})
	return a, err
}

// AssetFilter narrows a list of assets. Zero values do not filter.
type AssetFilter struct {
	Node     uuid.UUID // assets in this node or below it
	Unfiled  bool      // assets in no node
	Status   string
	Platform string
	// Search matches a case-insensitive substring of the name or address.
	Search string
	// Tags keeps the assets that carry every one of these tags.
	Tags []string
	Zone uuid.UUID // assets of this zone
}

// ListAssets returns one page of the assets of org in creation order.
func (s *Store) ListAssets(ctx context.Context, org uuid.UUID, f AssetFilter, p iam.Page) ([]Asset, string, error) {
	if (f.Status != "" && !validStatus(f.Status)) || len([]rune(f.Search)) > 200 {
		return nil, "", iam.ErrInvalid
	}
	tags, ok := normalizeTags(f.Tags)
	if !ok {
		return nil, "", iam.ErrInvalid
	}
	limit := limitOf(p)
	var out []Asset
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		// A node stands for itself and everything below it, as in access
		// policies and the accounts list.
		rows, err := tx.Query(ctx, `WITH RECURSIVE sub AS (
				SELECT n.id FROM nodes n WHERE n.org_id = $1 AND n.id = $3::uuid
				UNION SELECT n.id FROM nodes n JOIN sub ON n.parent_id = sub.id WHERE n.org_id = $1)
			SELECT `+assetColumns+` FROM assets a
			WHERE a.org_id = $1 AND a.id > $2
			  AND ($3::uuid IS NULL OR a.node_id IN (SELECT id FROM sub))
			  AND ($4 = '' OR a.status = $4)
			  AND ($5 = '' OR a.platform = $5)
			  AND ($6 = '' OR strpos(lower(a.name), lower($6)) > 0 OR strpos(a.address, lower($6)) > 0)
			  AND a.tags @> $8::text[]
			  AND ($9::uuid IS NULL OR a.zone_id = $9)
			  AND (NOT $10 OR a.node_id IS NULL)
			ORDER BY a.id LIMIT $7`, org, p.After, nullID(f.Node), f.Status, f.Platform, f.Search, limit+1, tags, nullID(f.Zone), f.Unfiled)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanAsset)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(a Asset) uuid.UUID { return a.ID })
	return out, next, nil
}

// AssetUpdate holds the fields to change; nil fields are kept. Node
// uuid.Nil takes the asset out of any node. Protocols, when set, replaces
// the whole list and must be accepted by the (new) platform.
type AssetUpdate struct {
	Name        *string
	Address     *string
	Platform    *string
	Node        *uuid.UUID
	Description *string
	Status      *string
	Protocols   *[]Protocol
	Tags        *[]string // replaces the whole set; empty removes every tag
	// Zone uuid.Nil takes the asset out of its zone.
	Zone *uuid.UUID
	// ForgetSSHHostKey and ForgetRDPCertificate clear what was trusted on
	// first use: the next connection trusts what the host presents
	// (ADR-0083), after a reinstall or a renewed certificate.
	ForgetSSHHostKey     bool
	ForgetRDPCertificate bool
	// ForgetSQLServerCertificate clears the SQL Server's (ADR-0105).
	ForgetSQLServerCertificate bool
	// Web replaces how a web asset is opened (ADR-0125);
	// ForgetWebCertificate clears its pinned certificate.
	Web                  *WebSettings
	ForgetWebCertificate bool
	// RDPCertificateCheck sets how the RDP certificate is checked
	// (ADR-0135); RDPCertificatePin sets the trusted fingerprint (any
	// form of hex pairs, SHA256: optional); RDPCertificateCA (PEM) and
	// RDPCertificateName set what authority checks, "" clearing them.
	RDPCertificateCheck *string
	RDPCertificatePin   *string
	RDPCertificateCA    *string
	RDPCertificateName  *string
}

// UpdateAsset changes an asset. Changing the platform keeps the protocols
// only if the new platform accepts all of them; otherwise the request must
// set protocols too.
func (s *Store) UpdateAsset(ctx context.Context, org, id uuid.UUID, up AssetUpdate) (Asset, error) {
	var a Asset
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		a, err = UpdateAssetTx(ctx, tx, org, id, up)
		return err
	})
	return a, err
}

// UpdateAssetTx is UpdateAsset in tx, a transaction scoped to org.
func UpdateAssetTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, up AssetUpdate) (Asset, error) {
	if up == (AssetUpdate{}) {
		return Asset{}, iam.ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !validName(v, 200, true) {
			return Asset{}, iam.ErrInvalid
		}
		up.Name = &v
	}
	if up.Address != nil {
		v, ok := normalizeAddress(*up.Address)
		if !ok {
			return Asset{}, iam.ErrInvalid
		}
		up.Address = &v
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Asset{}, iam.ErrInvalid
		}
		up.Description = &v
	}
	if up.Status != nil && !validStatus(*up.Status) {
		return Asset{}, iam.ErrInvalid
	}
	if up.Tags != nil {
		v, ok := normalizeTags(*up.Tags)
		if !ok {
			return Asset{}, iam.ErrInvalid
		}
		up.Tags = &v
	}
	if !normalizeRDPCheck(&up) {
		return Asset{}, iam.ErrInvalid
	}
	var a Asset
	err := func() error {
		// Lock the asset first: the checks below read its platform and
		// protocols, and a concurrent update must not slip in between.
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT true FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&locked); err != nil {
			return err
		}
		cur, err := getAsset(ctx, tx, org, id)
		if err != nil {
			return err
		}
		platformID := cur.Platform
		if up.Platform != nil {
			platformID = *up.Platform
		}
		platform, ok := PlatformByID(platformID)
		if !ok {
			return iam.ErrInvalid
		}
		protocols := cur.Protocols
		if up.Protocols != nil {
			if len(*up.Protocols) == 0 {
				return iam.ErrInvalid
			}
			protocols = *up.Protocols
		}
		if _, ok := platform.protocols(protocols); !ok {
			return iam.ErrInvalid
		}
		web, _, ok := webColumn(protocols, up.Web, cur.Web)
		if !ok {
			return iam.ErrInvalid
		}
		var node, zone *uuid.UUID
		if up.Node != nil {
			node = nullID(*up.Node)
		}
		if up.Zone != nil {
			if zone = nullID(*up.Zone); zone != nil {
				if err := checkZoned(ctx, tx, org, id); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE assets SET
				name = COALESCE($3, name),
				address = COALESCE($4, address),
				platform = $5,
				node_id = CASE WHEN $6 THEN $7 ELSE node_id END,
				description = COALESCE($8, description),
				status = COALESCE($9, status),
				tags = COALESCE($11::text[], tags),
				zone_id = CASE WHEN $12 THEN $13 ELSE zone_id END,
				ssh_host_key = CASE WHEN $14 THEN NULL ELSE ssh_host_key END,
				rdp_certificate = CASE WHEN $15 THEN NULL WHEN $20::text IS NOT NULL THEN $20 ELSE rdp_certificate END,
				rdp_certificate_check = COALESCE($19, rdp_certificate_check),
				rdp_certificate_ca = CASE WHEN $21::text IS NULL THEN rdp_certificate_ca ELSE NULLIF($21, '') END,
				rdp_certificate_name = CASE WHEN $22::text IS NULL THEN rdp_certificate_name ELSE NULLIF($22, '') END,
				sqlserver_certificate = CASE WHEN $16 THEN NULL ELSE sqlserver_certificate END,
				web_settings = $17,
				web_certificate = CASE WHEN $18 OR $17::jsonb IS NULL THEN NULL ELSE web_certificate END,
				updated_at = $10
			WHERE org_id = $1 AND id = $2`,
			org, id, up.Name, up.Address, platform.ID, up.Node != nil, node, up.Description, up.Status, now(), up.Tags,
			up.Zone != nil, zone, up.ForgetSSHHostKey, up.ForgetRDPCertificate, up.ForgetSQLServerCertificate,
			web, up.ForgetWebCertificate, up.RDPCertificateCheck, up.RDPCertificatePin, up.RDPCertificateCA,
			up.RDPCertificateName); err != nil {
			return err
		}
		if up.Protocols != nil {
			if err := setProtocols(ctx, tx, org, id, protocols); err != nil {
				return err
			}
		}
		if a, err = getAsset(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "asset", "update", id, map[string]any{"fields": fieldNames(map[string]bool{
			"name": up.Name != nil, "address": up.Address != nil, "platform": up.Platform != nil, "node_id": up.Node != nil,
			"description": up.Description != nil, "status": up.Status != nil, "protocols": up.Protocols != nil,
			"tags": up.Tags != nil, "zone_id": up.Zone != nil,
			"ssh_host_key":          up.ForgetSSHHostKey && cur.SSHHostKey != "",
			"rdp_certificate":       up.ForgetRDPCertificate && cur.RDPCertificate != "",
			"sqlserver_certificate": up.ForgetSQLServerCertificate && cur.SQLServerCertificate != "",
			"web_settings":          up.Web != nil,
			"web_certificate":       up.ForgetWebCertificate && cur.WebCertificate != "",
			"rdp_certificate_pin":   up.RDPCertificatePin != nil,
			"rdp_certificate_check": up.RDPCertificateCheck != nil,
			"rdp_certificate_ca":    up.RDPCertificateCA != nil,
			"rdp_certificate_name":  up.RDPCertificateName != nil})})
	}()
	return a, mapError(err)
}
