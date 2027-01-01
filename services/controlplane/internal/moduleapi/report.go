// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

/*
 * Compliance reports (ADR-0124): what a monthly report says of an
 * organization beyond the evidence summary. Who may open what now (each
 * member's accounts, by which policies, and when each was last opened),
 * and the connections of a period. It is what the policies and the
 * connection log already say: names, addresses, times, never a secret.
 * Read-only, under the evidence route, while the license entitles the
 * module.
 */

// MaxReachMembers is the most members one page of access lists.
const MaxReachMembers = 100

// MaxConnections is the most connections one page lists.
const MaxConnections = 1000

// ReachPolicy names a policy.
type ReachPolicy struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// ReachAccount is an account a member may open.
type ReachAccount struct {
	AccountID  uuid.UUID `json:"account_id"`
	Account    string    `json:"account"`
	Privileged bool      `json:"privileged"`
	AssetID    uuid.UUID `json:"asset_id"`
	Asset      string    `json:"asset"`
	Address    string    `json:"address"`
	Platform   string    `json:"platform"`
	Protocols  []string  `json:"protocols"`
	Actions    []string  `json:"actions"`
	// Conditional: a source address or a schedule narrows it.
	Conditional bool          `json:"conditional"`
	Policies    []ReachPolicy `json:"policies"`
	// LastUsedAt is the member's last connection on the account.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// ReachMember is a member and what they may open.
type ReachMember struct {
	ID          uuid.UUID      `json:"id"`
	Username    string         `json:"username"`
	DisplayName string         `json:"display_name"`
	Status      string         `json:"status"`
	External    bool           `json:"external"`
	Accounts    []ReachAccount `json:"accounts"`
}

// ReachPage is a page of members. Truncated: the organization has more
// account and protocol pairs than a report looks at.
type ReachPage struct {
	Items     []ReachMember `json:"items"`
	Next      string        `json:"next,omitempty"`
	Truncated bool          `json:"truncated"`
}

func (h *Handler) evidenceAccess(w http.ResponseWriter, r *http.Request, c call) {
	after := uuid.Nil
	if s := r.URL.Query().Get("after"); s != "" {
		var err error
		if after, err = uuid.Parse(s); err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
	}
	limit, ok := queryLimit(r, MaxReachMembers)
	if !ok {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Access == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	var page ReachPage
	err := h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.id, u.username, u.display_name, u.status, m.external
			FROM org_members m JOIN users u ON u.id = m.user_id
			WHERE m.org_id = $1 AND u.id > $2 ORDER BY u.id LIMIT $3`, c.org, after, limit+1)
		if err != nil {
			return err
		}
		page.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReachMember, error) {
			var m ReachMember
			err := row.Scan(&m.ID, &m.Username, &m.DisplayName, &m.Status, &m.External)
			m.Accounts = []ReachAccount{}
			return m, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.Next = page.Items[limit-1].ID.String()
	}
	ids := make([]uuid.UUID, len(page.Items))
	for i, m := range page.Items {
		ids[i] = m.ID
	}
	reach, truncated, err := h.Access.Reach(ctx, c.org, ids, h.now().UTC())
	if err != nil {
		h.internal(w, r, err)
		return
	}
	page.Truncated = truncated
	type pair struct{ user, account uuid.UUID }
	used := map[pair]time.Time{}
	names := map[uuid.UUID]string{}
	err = h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT user_id, account_id, max(started_at) FROM connections
			WHERE org_id = $1 AND user_id = ANY($2) AND started_at IS NOT NULL GROUP BY 1, 2`, c.org, ids)
		if err != nil {
			return err
		}
		var p pair
		var at time.Time
		if _, err := pgx.ForEachRow(rows, []any{&p.user, &p.account, &at}, func() error { used[p] = at; return nil }); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT id, name FROM access_policies WHERE org_id = $1", c.org)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var name string
		_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil })
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	for i := range page.Items {
		m := &page.Items[i]
		for _, a := range reach[m.ID] {
			ra := ReachAccount{AccountID: a.Account, Account: a.Username, Privileged: a.Privileged, AssetID: a.Asset, Asset: a.AssetName,
				Address: a.Address, Platform: a.Platform, Protocols: a.Protocols, Actions: a.Actions, Conditional: a.Conditional,
				Policies: make([]ReachPolicy, 0, len(a.Policies))}
			for _, p := range a.Policies {
				ra.Policies = append(ra.Policies, ReachPolicy{ID: p, Name: names[p]})
			}
			if at, ok := used[pair{m.ID, a.Account}]; ok {
				ra.LastUsedAt = &at
			}
			m.Accounts = append(m.Accounts, ra)
		}
	}
	if page.Items == nil {
		page.Items = []ReachMember{}
	}
	write(w, http.StatusOK, page)
}

// ReportConnection is a connection opened in a period.
type ReportConnection struct {
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"user_id"`
	Username   string     `json:"username"`
	AccountID  uuid.UUID  `json:"account_id"`
	Account    string     `json:"account"`
	Privileged bool       `json:"privileged"`
	AssetID    uuid.UUID  `json:"asset_id"`
	Asset      string     `json:"asset"`
	Protocol   string     `json:"protocol"`
	Client     string     `json:"client_address"`
	StartedAt  time.Time  `json:"started_at"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	Recorded   bool       `json:"recorded"`
	Policies   []string   `json:"policies"`
}

// ConnectionPage is a page of connections, by start then ID; Next is the
// cursor of the following page, empty on the last.
type ConnectionPage struct {
	Items []ReportConnection `json:"items"`
	Next  string             `json:"next,omitempty"`
}

func (h *Handler) evidenceConnections(w http.ResponseWriter, r *http.Request, c call) {
	q := r.URL.Query()
	from, err1 := time.Parse(time.RFC3339, q.Get("from"))
	to, err2 := time.Parse(time.RFC3339, q.Get("to"))
	limit, ok := queryLimit(r, MaxConnections)
	if err1 != nil || err2 != nil || !ok || !to.After(from) || to.Sub(from) > 400*24*time.Hour {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	afterAt, afterID := from.Add(-time.Nanosecond), uuid.Nil
	if s := q.Get("after"); s != "" {
		at, id, ok := parseTimeCursor(s)
		if !ok {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		afterAt, afterID = at, id
	}
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	var page ConnectionPage
	err := h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id, c.user_id, u.username, c.account_id, ac.username, ac.privileged, c.asset_id, a.name,
				c.protocol, c.client_address, c.started_at, c.ended_at,
				EXISTS (SELECT 1 FROM recordings r WHERE r.org_id = c.org_id AND r.connection_id = c.id),
				coalesce((SELECT array_agg(p.name ORDER BY p.name) FROM access_policies p WHERE p.org_id = c.org_id AND p.id = ANY(c.policies)), '{}')
			FROM connections c
			JOIN users u ON u.id = c.user_id
			JOIN history_accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id
			JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
			WHERE c.org_id = $1 AND c.started_at IS NOT NULL AND c.started_at >= $2 AND c.started_at < $3
			  AND (c.started_at, c.id) > ($4, $5)
			ORDER BY c.started_at, c.id LIMIT $6`, c.org, from, to, afterAt, afterID, limit+1)
		if err != nil {
			return err
		}
		page.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReportConnection, error) {
			var x ReportConnection
			err := row.Scan(&x.ID, &x.UserID, &x.Username, &x.AccountID, &x.Account, &x.Privileged, &x.AssetID, &x.Asset,
				&x.Protocol, &x.Client, &x.StartedAt, &x.EndedAt, &x.Recorded, &x.Policies)
			return x, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.Next = last.StartedAt.UTC().Format(time.RFC3339Nano) + "/" + last.ID.String()
	}
	if page.Items == nil {
		page.Items = []ReportConnection{}
	}
	write(w, http.StatusOK, page)
}

// queryLimit reads ?limit, 1 to max, max by default.
func queryLimit(r *http.Request, most int) (int, bool) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return most, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= most
}

// parseTimeCursor reads "<RFC 3339 time>/<id>".
func parseTimeCursor(s string) (time.Time, uuid.UUID, bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			at, err1 := time.Parse(time.RFC3339Nano, s[:i])
			id, err2 := uuid.Parse(s[i+1:])
			return at, id, err1 == nil && err2 == nil
		}
	}
	return time.Time{}, uuid.Nil, false
}
