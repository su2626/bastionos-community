// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Operations & HA (ADR-0080): what the module watches is the state of the
// installation, read here once a minute. It is names, statuses, counts and
// times: never an address with credentials, an error text, a secret or a
// person's data. The module stops, restarts or changes nothing: a drill's
// failure is caused by an operator, the module measures it.

// Health reads this control-plane replica's readiness (the checks of
// /system/health).
type Health func(ctx context.Context) (status string, checks map[string]string, ready bool)

// LicenseState reads the installation's license (licensing.Store.State,
// summarized).
type LicenseState func(ctx context.Context) (LicenseSummary, error)

// LicenseSummary is what Operations & HA knows of the license.
type LicenseSummary struct {
	Status     string     `json:"status"`
	Edition    string     `json:"edition,omitempty"`
	NotAfter   *time.Time `json:"not_after,omitempty"`
	GraceUntil *time.Time `json:"grace_until,omitempty"`
	SeatsUsed  int        `json:"seats_used"`
	SeatsTotal int        `json:"seats_total"`
	Limited    string     `json:"limited,omitempty"`
}

// OperationsState is the installation at one instant.
type OperationsState struct {
	GeneratedAt  time.Time         `json:"generated_at"`
	ControlPlane ControlPlaneState `json:"control_plane"`
	License      *LicenseSummary   `json:"license,omitempty"`
	// Freeze is the full freeze of the installation, if any (ADR-0046).
	Freeze *time.Time `json:"frozen_since,omitempty"`
	// Gateways hold connections: one is seen only while it holds one.
	Gateways          []GatewayState     `json:"gateways"`
	AuditDestinations []DestinationState `json:"audit_destinations"`
	Organizations     []OrgOperations    `json:"organizations"`
}

// ControlPlaneState is the replica that answered.
type ControlPlaneState struct {
	Instance string            `json:"instance"`
	Version  string            `json:"version"`
	Status   string            `json:"status"`
	Checks   map[string]string `json:"checks"`
}

// GatewayState is a gateway identity, by the open connections it holds.
type GatewayState struct {
	Identity string     `json:"identity"`
	Open     int        `json:"open"`
	SeenAt   *time.Time `json:"seen_at,omitempty"`
}

// DestinationState is an audit export destination's delivery (ADR-0050).
type DestinationState struct {
	ID             uuid.UUID  `json:"id"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	Status         string     `json:"status"`
	LastDeliveryAt *time.Time `json:"last_delivery_at,omitempty"`
	FailingSince   *time.Time `json:"failing_since,omitempty"`
	Backlog        int64      `json:"backlog"`
}

// OrgOperations is what one organization runs: its links to remote sites
// and relays, its directories, its audit checkpoints and freezes.
type OrgOperations struct {
	ID           uuid.UUID        `json:"id"`
	Slug         string           `json:"slug"`
	Name         string           `json:"name"`
	Status       string           `json:"status"`
	Connectors   []ConnectorState `json:"connectors"`
	Relays       []RelayState     `json:"relays"`
	Directories  []DirectoryState `json:"directories"`
	CheckpointAt *time.Time       `json:"checkpoint_at,omitempty"`
	Freezes      int              `json:"freezes"`
}

// ConnectorState is a site connector (ADR-0042), as a gateway last saw it.
type ConnectorState struct {
	ID       uuid.UUID  `json:"id"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	SeenAt   *time.Time `json:"seen_at,omitempty"`
	Instance string     `json:"instance,omitempty"`
}

// RelayState is an access relay (ADR-0043) and the entry replicas linked
// to it.
type RelayState struct {
	ID            uuid.UUID  `json:"id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	Links         int        `json:"links"`
	SeenAt        *time.Time `json:"seen_at,omitempty"`
	KeyMismatchAt *time.Time `json:"key_mismatch_at,omitempty"`
}

// DirectoryState is a directory and its synchronization: one whose last
// run is later than its last success is failing.
type DirectoryState struct {
	ID            uuid.UUID  `json:"id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
}

// operationsState answers GET /orgs/{system}/operations/state: only for
// the system organization, the installation's own.
func (h *Handler) operationsState(w http.ResponseWriter, r *http.Request, c call) {
	if c.org != store.SystemOrgID {
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	st := OperationsState{GeneratedAt: h.now().UTC(), Gateways: []GatewayState{}, AuditDestinations: []DestinationState{}, Organizations: []OrgOperations{}}
	st.ControlPlane = ControlPlaneState{Instance: hostname(), Version: h.Version, Status: "ready", Checks: map[string]string{}}
	if h.Health != nil {
		status, checks, _ := h.Health(ctx)
		st.ControlPlane.Status = status
		for k, v := range checks {
			st.ControlPlane.Checks[k] = v
		}
	}
	if h.LicenseState != nil {
		l, err := h.LicenseState(ctx)
		if err != nil {
			h.internal(w, r, err)
			return
		}
		st.License = &l
	}
	var orgs []OrgOperations
	err := h.DB.InSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT min(created_at) FROM panic_installation_freezes WHERE lifted_at IS NULL").Scan(&st.Freeze); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, name, kind, status, last_delivery_at, failing_since, backlog FROM audit_destinations ORDER BY lower(name), id`)
		if err != nil {
			return err
		}
		if st.AuditDestinations, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DestinationState, error) {
			var d DestinationState
			err := r.Scan(&d.ID, &d.Name, &d.Kind, &d.Status, &d.LastDeliveryAt, &d.FailingSince, &d.Backlog)
			return d, err
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT id, slug, display_name, status FROM organizations ORDER BY slug, id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (OrgOperations, error) {
			var o OrgOperations
			err := r.Scan(&o.ID, &o.Slug, &o.Name, &o.Status)
			return o, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	gateways := map[string]*GatewayState{}
	for i := range orgs {
		if err := h.orgOperations(ctx, &orgs[i], gateways); err != nil {
			h.internal(w, r, err)
			return
		}
	}
	st.Organizations = orgs
	for _, g := range gateways {
		st.Gateways = append(st.Gateways, *g)
	}
	sortGateways(st.Gateways)
	w.Header().Set("Cache-Control", "no-store")
	write(w, http.StatusOK, st)
}

// orgOperations reads one organization's part, and adds its open
// connections to the gateways holding them.
func (h *Handler) orgOperations(ctx context.Context, o *OrgOperations, gateways map[string]*GatewayState) error {
	o.Connectors, o.Relays, o.Directories = []ConnectorState{}, []RelayState{}, []DirectoryState{}
	return h.DB.InOrg(ctx, o.ID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id, name, status, seen_at, coalesce(seen_instance, '') FROM connectors WHERE org_id = $1 ORDER BY lower(name), id", o.ID)
		if err != nil {
			return err
		}
		if o.Connectors, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ConnectorState, error) {
			var c ConnectorState
			err := r.Scan(&c.ID, &c.Name, &c.Status, &c.SeenAt, &c.Instance)
			return c, err
		}); err != nil {
			return err
		}
		// Links: the entry replicas that reported lately, as the relays'
		// page counts them; the last report, of any.
		rows, err = tx.Query(ctx, `SELECT r.id, r.name, r.status, count(l.instance) FILTER (WHERE l.seen_at >= $2), max(l.seen_at), r.key_mismatch_at
			FROM relays r LEFT JOIN relay_links l ON l.org_id = r.org_id AND l.relay_id = r.id
			WHERE r.org_id = $1 GROUP BY r.id ORDER BY lower(r.name), r.id`, o.ID, h.now().Add(-inventory.RelaySeenFor))
		if err != nil {
			return err
		}
		if o.Relays, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RelayState, error) {
			var x RelayState
			err := r.Scan(&x.ID, &x.Name, &x.Status, &x.Links, &x.SeenAt, &x.KeyMismatchAt)
			return x, err
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT id, name, status, last_run_at, last_success_at FROM directories WHERE org_id = $1 AND deleted_at IS NULL ORDER BY lower(name), id", o.ID)
		if err != nil {
			return err
		}
		if o.Directories, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DirectoryState, error) {
			var d DirectoryState
			err := r.Scan(&d.ID, &d.Name, &d.Status, &d.LastRunAt, &d.LastSuccessAt)
			return d, err
		}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT max(signed_at) FROM audit_checkpoints WHERE org_id = $1", o.ID).Scan(&o.CheckpointAt); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM panic_freezes WHERE org_id = $1 AND lifted_at IS NULL", o.ID).Scan(&o.Freezes); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT gateway, count(*), max(coalesce(last_seen_at, authorized_at)) FROM connections
			WHERE org_id = $1 AND status IN ('authorized', 'active') GROUP BY gateway`, o.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int
			var seen *time.Time
			if err := rows.Scan(&id, &n, &seen); err != nil {
				return err
			}
			g := gateways[id]
			if g == nil {
				g = &GatewayState{Identity: id}
				gateways[id] = g
			}
			g.Open += n
			if seen != nil && (g.SeenAt == nil || seen.After(*g.SeenAt)) {
				g.SeenAt = seen
			}
		}
		return rows.Err()
	})
}

func sortGateways(g []GatewayState) {
	slices.SortFunc(g, func(a, b GatewayState) int { return strings.Compare(a.Identity, b.Identity) })
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}
