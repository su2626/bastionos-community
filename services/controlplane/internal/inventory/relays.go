// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Access relays (ADR-0043): the Internet-facing points of entry of an
// organization's external users. The relay entry of the central BastionOS
// dials out to each of them; the control plane only declares them, tells
// the entry which to dial, and shows what the entry reports.

// RelaySeenFor is how long after an entry's last report a link counts as
// open: three reports.
const RelaySeenFor = 90 * time.Second

// Relay is an access relay.
type Relay struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	// Address is the host:port of the relay's link listener.
	Address string
	// HostKey is the fingerprint of the relay's key ("SHA256:...").
	HostKey string
	// PublicName is the name users reach the relay at, "" when not given:
	// single sign-on through the relay needs it (ADR-0043).
	PublicName string
	// KeyMismatchAt is when an entry last met another key at Address.
	KeyMismatchAt *time.Time
	// Links are the links the entry replicas reported lately.
	Links     []RelayLink
	CreatedAt time.Time
	UpdatedAt time.Time
}

// RelayLink is a link an entry replica holds.
type RelayLink struct {
	Instance    string    `json:"instance"`
	SeenAt      time.Time `json:"seen_at"`
	Connections int       `json:"connections"`
}

// Connected reports whether an entry holds a link to the relay.
func (r Relay) Connected() bool { return r.Status == iam.StatusActive && len(r.Links) > 0 }

// Connections is the number of users' connections the links carried at
// their last report.
func (r Relay) Connections() int {
	n := 0
	for _, l := range r.Links {
		n += l.Connections
	}
	return n
}

var (
	relayHostKey    = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	relayPublicName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
)

// validPublicName accepts a lower-case host name with an optional port, or
// "" (none).
func validPublicName(s string) bool {
	return s == "" || (len(s) <= 259 && relayPublicName.MatchString(s))
}

// validRelayAddress accepts host:port, the host being a name or an IP
// address (in brackets for IPv6).
func validRelayAddress(s string) bool {
	if len(s) > 261 {
		return false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || len(host) > 253 {
		return false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c > unicode.MaxASCII || (!unicode.IsLetter(c) && !unicode.IsDigit(c) && c != '-') {
				return false
			}
		}
	}
	return true
}

// The links of a relay are those reported since $3.
const relayColumns = `r.id, r.org_id, r.name, r.description, r.status, r.address, r.host_key, coalesce(r.public_name, ''), r.key_mismatch_at,
	coalesce((SELECT jsonb_agg(jsonb_build_object('instance', l.instance, 'seen_at', l.seen_at, 'connections', l.connections)
			ORDER BY l.instance)
		FROM relay_links l WHERE l.org_id = r.org_id AND l.relay_id = r.id AND l.seen_at > $3 AND r.status = 'active'), '[]'),
	r.created_at, r.updated_at`

func scanRelay(row pgx.CollectableRow) (Relay, error) {
	var r Relay
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.Description, &r.Status, &r.Address, &r.HostKey, &r.PublicName, &r.KeyMismatchAt, &r.Links,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func getRelay(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Relay, error) {
	rows, err := tx.Query(ctx, "SELECT "+relayColumns+" FROM relays r WHERE r.org_id = $1 AND r.id = $2",
		org, id, now().Add(-RelaySeenFor))
	if err != nil {
		return Relay{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanRelay)
}

// RelayInput describes a relay to create.
type RelayInput struct {
	Name        string
	Description string
	Address     string
	HostKey     string
	PublicName  string
}

// ErrRelayKeyTaken is returned when another relay of the installation, in any
// organization, already has the key.
var ErrRelayKeyTaken = errors.New("inventory: relay key already declared")

// relayError maps a write's error, telling a key already declared apart.
func relayError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "relays_host_key" {
		return ErrRelayKeyTaken
	}
	return mapError(err)
}

// CreateRelay declares an active relay: the entry dials it at its next
// synchronization.
func (s *Store) CreateRelay(ctx context.Context, org uuid.UUID, in RelayInput) (Relay, error) {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	in.Address, in.HostKey, in.PublicName = strings.TrimSpace(in.Address), strings.TrimSpace(in.HostKey), strings.TrimSpace(in.PublicName)
	if !validName(in.Name, 200, true) || !validDescription(in.Description) || !validRelayAddress(in.Address) ||
		!relayHostKey.MatchString(in.HostKey) || !validPublicName(in.PublicName) {
		return Relay{}, iam.ErrInvalid
	}
	var r Relay
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		id := newID()
		if _, err := tx.Exec(ctx, `INSERT INTO relays (id, org_id, name, description, address, host_key, public_name)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''))`,
			id, org, in.Name, in.Description, in.Address, in.HostKey, in.PublicName); err != nil {
			return relayError(err)
		}
		var err error
		if r, err = getRelay(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "relay", "create", id, map[string]any{"name": r.Name, "address": r.Address, "host_key": r.HostKey})
	})
	return r, err
}

// GetRelay returns one relay of org.
func (s *Store) GetRelay(ctx context.Context, org, id uuid.UUID) (Relay, error) {
	var r Relay
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		r, err = getRelay(ctx, tx, org, id)
		return err
	})
	return r, err
}

// ListRelays returns one page of the relays of org in creation order;
// search matches a case-insensitive substring of the name or the address.
func (s *Store) ListRelays(ctx context.Context, org uuid.UUID, search string, p iam.Page) ([]Relay, string, error) {
	if len([]rune(search)) > 200 {
		return nil, "", iam.ErrInvalid
	}
	limit := limitOf(p)
	var out []Relay
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+relayColumns+` FROM relays r
			WHERE r.org_id = $1 AND r.id > $2
				AND ($4 = '' OR strpos(lower(r.name), lower($4)) > 0 OR strpos(lower(r.address), lower($4)) > 0)
			ORDER BY r.id LIMIT $5`, org, p.After, now().Add(-RelaySeenFor), search, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanRelay)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(r Relay) uuid.UUID { return r.ID })
	return out, next, nil
}

// RelayUpdate holds the fields to change; nil fields are kept.
type RelayUpdate struct {
	Name        *string
	Description *string
	Status      *string
	Address     *string
	HostKey     *string
	// PublicName "" removes it.
	PublicName *string
}

// UpdateRelay changes a relay. The entry ends the links of a relay that is
// disabled, or whose address or key changed, at its next synchronization;
// a new address or key forgets the last key mismatch.
func (s *Store) UpdateRelay(ctx context.Context, org, id uuid.UUID, up RelayUpdate) (Relay, error) {
	if up == (RelayUpdate{}) {
		return Relay{}, iam.ErrInvalid
	}
	trim := func(p **string, valid func(string) bool) bool {
		if *p == nil {
			return true
		}
		v := strings.TrimSpace(**p)
		*p = &v
		return valid(v)
	}
	if !trim(&up.Name, func(v string) bool { return validName(v, 200, true) }) || !trim(&up.Description, validDescription) ||
		!trim(&up.Address, validRelayAddress) || !trim(&up.HostKey, relayHostKey.MatchString) || !trim(&up.PublicName, validPublicName) ||
		(up.Status != nil && !validStatus(*up.Status)) {
		return Relay{}, iam.ErrInvalid
	}
	var r Relay
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE relays SET name = COALESCE($3, name), description = COALESCE($4, description),
				status = COALESCE($5, status), address = COALESCE($6, address), host_key = COALESCE($7, host_key),
				key_mismatch_at = CASE WHEN $6::text IS NULL AND $7::text IS NULL THEN key_mismatch_at END, updated_at = $8,
				public_name = CASE WHEN $9::text IS NULL THEN public_name ELSE NULLIF($9, '') END
			WHERE org_id = $1 AND id = $2`, org, id, up.Name, up.Description, up.Status, up.Address, up.HostKey, now(), up.PublicName)
		if err != nil {
			return relayError(err)
		}
		if tag.RowsAffected() == 0 {
			return iam.ErrNotFound
		}
		if r, err = getRelay(ctx, tx, org, id); err != nil {
			return err
		}
		fields := []string{}
		for _, f := range []struct {
			name string
			set  bool
		}{{"name", up.Name != nil}, {"description", up.Description != nil}, {"status", up.Status != nil},
			{"address", up.Address != nil}, {"host_key", up.HostKey != nil}, {"public_name", up.PublicName != nil}} {
			if f.set {
				fields = append(fields, f.name)
			}
		}
		extra := map[string]any{"fields": fields}
		if up.Status != nil {
			extra["status"] = r.Status
		}
		if up.Address != nil {
			extra["address"] = r.Address
		}
		if up.HostKey != nil {
			extra["host_key"] = r.HostKey
		}
		if up.PublicName != nil {
			extra["public_name"] = r.PublicName
		}
		return changed(ctx, tx, org, "relay", "update", id, extra)
	})
	return r, err
}

// DeleteRelay deletes a relay; the entry ends its links at its next
// synchronization. ErrInUse is returned for a relay that history refers
// to: it can only be disabled.
func (s *Store) DeleteRelay(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "SELECT name FROM relays WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&name); err != nil {
			return err
		}
		if err := changed(ctx, tx, org, "relay", "delete", id, map[string]any{"name": name}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM relays WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return inUse(err)
		}
		return nil
	})
}

// RelayState is what an entry replica reports of a relay it dials.
type RelayState struct {
	ID          uuid.UUID
	Connected   bool
	Connections int
	// KeyMismatch: the last attempt met another key than the declared one.
	KeyMismatch bool
}

// RelayTarget is a relay an entry must dial.
type RelayTarget struct {
	ID      uuid.UUID
	Org     uuid.UUID
	Name    string
	Address string
	HostKey string
}

// RelaysSync records what the entry replica instance reports, and returns
// the relays to dial: the active relays of the active organizations. A
// link it holds to any other relay is one it must end. A key mismatch is
// audited when it appears, not at each report.
func (s *Store) RelaysSync(ctx context.Context, instance string, states []RelayState) ([]RelayTarget, error) {
	if instance == "" {
		return nil, iam.ErrInvalid
	}
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations WHERE status = 'active' ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return nil, err
	}
	reported := make(map[uuid.UUID]RelayState, len(states))
	for _, st := range states {
		reported[st.ID] = st
	}
	at := now()
	out := []RelayTarget{}
	for _, org := range orgs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT id, org_id, name, address, host_key FROM relays WHERE org_id = $1 AND status = 'active' ORDER BY id", org)
			if err != nil {
				return err
			}
			targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RelayTarget])
			if err != nil {
				return err
			}
			held := []uuid.UUID{}
			for _, t := range targets {
				st, ok := reported[t.ID]
				switch {
				case !ok:
				case st.Connected:
					held = append(held, t.ID)
					if _, err := tx.Exec(ctx, `INSERT INTO relay_links (org_id, relay_id, instance, seen_at, connections) VALUES ($1, $2, $3, $4, $5)
						ON CONFLICT (org_id, relay_id, instance) DO UPDATE SET seen_at = EXCLUDED.seen_at, connections = EXCLUDED.connections`,
						org, t.ID, instance, at, max(st.Connections, 0)); err != nil {
						return err
					}
					// A mismatch no replica met again lately is over.
					if _, err := tx.Exec(ctx, "UPDATE relays SET key_mismatch_at = NULL WHERE org_id = $1 AND id = $2 AND key_mismatch_at < $3",
						org, t.ID, at.Add(-RelaySeenFor)); err != nil {
						return err
					}
				case st.KeyMismatch:
					var before *time.Time
					if err := tx.QueryRow(ctx, "SELECT key_mismatch_at FROM relays WHERE org_id = $1 AND id = $2 FOR UPDATE", org, t.ID).
						Scan(&before); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, "UPDATE relays SET key_mismatch_at = $3 WHERE org_id = $1 AND id = $2", org, t.ID, at); err != nil {
						return err
					}
					if before == nil {
						if err := audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Outcome: audit.Failure,
							Actor:  &audit.Actor{Type: audit.ActorSystem, Display: instance},
							Target: map[string]string{"relay_id": t.ID.String()},
							Data:   audit.Change("relay", "host_key.refused", t.ID, map[string]any{"address": t.Address})}); err != nil {
							return err
						}
					}
				}
			}
			// Links this replica no longer holds, or holds to a relay
			// that is no longer to be dialled.
			if _, err := tx.Exec(ctx, "DELETE FROM relay_links WHERE org_id = $1 AND instance = $2 AND NOT (relay_id = ANY($3))",
				org, instance, held); err != nil {
				return err
			}
			out = append(out, targets...)
			return nil
		})
		if err != nil {
			return nil, mapError(err)
		}
	}
	slices.SortFunc(out, func(a, b RelayTarget) int { return strings.Compare(a.ID.String(), b.ID.String()) })
	return out, nil
}
