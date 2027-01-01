// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Security Intelligence (ADR-0087): the module reads each organization's
// sign-ins and access decisions, in the order of its audit chain, and the
// facts of its accounts. It is what the audit chain already says, by
// event, and never a secret: names, addresses, times, outcomes and reason
// codes.

// The audit schemas the module reads.
const (
	schemaLoginSucceeded = audit.LoginSucceeded
	schemaLoginFailed    = audit.LoginFailed
	schemaAccessDecision = "bastionos.audit.access.decision/v1"
)

// Activity kinds.
const (
	ActivitySignIn       = "sign_in"
	ActivitySignInFailed = "sign_in_failed"
	ActivityAccess       = "access"
)

// SecurityOrg is an organization of the installation.
type SecurityOrg struct {
	ID     uuid.UUID `json:"id"`
	Slug   string    `json:"slug"`
	Name   string    `json:"name"`
	Status string    `json:"status"`
}

// Activity is one sign-in or access decision.
type Activity struct {
	Seq        int64      `json:"seq"`
	Time       time.Time  `json:"time"`
	Kind       string     `json:"kind"`
	Outcome    string     `json:"outcome"`
	UserID     *uuid.UUID `json:"user_id,omitempty"`
	Username   string     `json:"username"`
	SourceIP   string     `json:"source_ip,omitempty"`
	AccountID  *uuid.UUID `json:"account_id,omitempty"`
	Account    string     `json:"account,omitempty"`
	Asset      string     `json:"asset,omitempty"`
	Privileged bool       `json:"privileged,omitempty"`
	Protocol   string     `json:"protocol,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// ActivityPage is a page of activity. Next is the last event looked at,
// which may not be in Items (an event of another kind); More is whether
// events after it were left for another page.
type ActivityPage struct {
	Items []Activity `json:"items"`
	Next  int64      `json:"next"`
	More  bool       `json:"more"`
}

// SecurityAccount is what the module knows of an account: never its
// secret.
type SecurityAccount struct {
	ID              uuid.UUID  `json:"id"`
	Username        string     `json:"username"`
	Asset           string     `json:"asset"`
	CredentialType  string     `json:"credential_type"`
	Privileged      bool       `json:"privileged"`
	Status          string     `json:"status"`
	HasSecret       bool       `json:"has_secret"`
	SecretUpdatedAt *time.Time `json:"secret_updated_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}

// SecurityAccountPage is a page of accounts by ID; Next is empty after
// the last.
type SecurityAccountPage struct {
	Items []SecurityAccount `json:"items"`
	Next  string            `json:"next,omitempty"`
}

// Bounds of a page.
const (
	maxActivity        = 1000
	maxSecurityAccount = 1000
)

func pageLimit(r *http.Request, max int) (int, bool) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return max, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, false
	}
	return min(n, max), true
}

// securityOrganizations lists the organizations (system organization
// only).
func (h *Handler) securityOrganizations(w http.ResponseWriter, r *http.Request, c call) {
	if c.org != store.SystemOrgID {
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	var orgs []SecurityOrg
	err := h.DB.InSystem(r.Context(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT id, slug, display_name, status FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecurityOrg, error) {
			var o SecurityOrg
			err := r.Scan(&o.ID, &o.Slug, &o.Name, &o.Status)
			return o, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	write(w, http.StatusOK, struct {
		Items []SecurityOrg `json:"items"`
	}{append([]SecurityOrg{}, orgs...)})
}

// securityActivity reads org's sign-ins and access decisions after the
// sequence number after: at most limit events of the chain are looked at.
func (h *Handler) securityActivity(w http.ResponseWriter, r *http.Request, c call) {
	after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if err != nil || after < 0 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	limit, ok := pageLimit(r, maxActivity)
	if !ok {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	page := ActivityPage{Items: []Activity{}, Next: after}
	err = h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		// One more than the page tells whether more are left.
		rows, err := tx.Query(ctx, `SELECT seq, schema, envelope FROM audit_events WHERE org_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`,
			c.org, after, limit+1)
		if err != nil {
			return err
		}
		type row struct {
			seq      int64
			schema   string
			envelope []byte
		}
		got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			err := r.Scan(&x.seq, &x.schema, &x.envelope)
			return x, err
		})
		if err != nil {
			return err
		}
		if len(got) > limit {
			got, page.More = got[:limit], true
		}
		var accounts []uuid.UUID
		for _, x := range got {
			page.Next = x.seq
			if x.schema != schemaLoginSucceeded && x.schema != schemaLoginFailed && x.schema != schemaAccessDecision {
				continue
			}
			var e audit.Envelope
			if err := json.Unmarshal(x.envelope, &e); err != nil {
				continue // the chain's verification reports it
			}
			a, ok := activity(x.seq, x.schema, e)
			if !ok {
				continue
			}
			if a.AccountID != nil {
				accounts = append(accounts, *a.AccountID)
			}
			page.Items = append(page.Items, a)
		}
		if len(accounts) == 0 {
			return nil
		}
		// The accounts' names now: a renamed account is named as it is.
		rows, err = tx.Query(ctx, `SELECT ac.id, ac.username, a.name, ac.privileged FROM history_accounts ac
			JOIN history_assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id WHERE ac.org_id = $1 AND ac.id = ANY($2)`, c.org, accounts)
		if err != nil {
			return err
		}
		type named struct {
			account, asset string
			privileged     bool
		}
		names := map[uuid.UUID]named{}
		for rows.Next() {
			var id uuid.UUID
			var n named
			if err := rows.Scan(&id, &n.account, &n.asset, &n.privileged); err != nil {
				return err
			}
			names[id] = n
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range page.Items {
			if id := page.Items[i].AccountID; id != nil {
				n := names[*id]
				page.Items[i].Account, page.Items[i].Asset, page.Items[i].Privileged = n.account, n.asset, n.privileged
			}
		}
		return nil
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	write(w, http.StatusOK, page)
}

// activity projects an audit event. A sign-in that still waits for its
// second factor is not one yet: the event that completes it is.
func activity(seq int64, schema string, e audit.Envelope) (Activity, bool) {
	t, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return Activity{}, false
	}
	a := Activity{Seq: seq, Time: t.UTC(), Outcome: e.Outcome, Username: e.Actor.Display}
	if e.Actor.Type == audit.ActorUser {
		if id, err := uuid.Parse(e.Actor.ID); err == nil {
			a.UserID = &id
		}
	}
	str := func(k string) string {
		s, _ := e.Data[k].(string)
		return s
	}
	a.SourceIP = str("source_ip")
	switch schema {
	case schemaLoginSucceeded:
		if str("second_factor") == "pending" {
			return Activity{}, false
		}
		a.Kind = ActivitySignIn
	case schemaLoginFailed:
		a.Kind, a.Reason = ActivitySignInFailed, str("reason")
	case schemaAccessDecision:
		a.Kind, a.Reason, a.Protocol = ActivityAccess, str("reason"), e.Target["protocol"]
		if id, err := uuid.Parse(e.Target["account_id"]); err == nil {
			a.AccountID = &id
		}
	}
	return a, true
}

// securityAccounts reads org's accounts after the ID after, by ID.
func (h *Handler) securityAccounts(w http.ResponseWriter, r *http.Request, c call) {
	after := uuid.Nil
	if s := r.URL.Query().Get("after"); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		after = id
	}
	limit, ok := pageLimit(r, maxSecurityAccount)
	if !ok {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	page := SecurityAccountPage{Items: []SecurityAccount{}}
	err := h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		// The last use is the last connection started with the account
		// (connections_account, migration 0070).
		rows, err := tx.Query(ctx, `SELECT ac.id, ac.username, a.name, ac.credential_type, ac.privileged,
				CASE WHEN ac.status = 'active' AND a.status = 'active' THEN 'active' ELSE 'disabled' END,
				ac.secret_ref IS NOT NULL, ac.secret_updated_at, ac.created_at,
				(SELECT max(cn.started_at) FROM connections cn WHERE cn.org_id = ac.org_id AND cn.account_id = ac.id AND cn.started_at IS NOT NULL)
			FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id > $2 ORDER BY ac.id LIMIT $3`, c.org, after, limit+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecurityAccount, error) {
			var a SecurityAccount
			err := r.Scan(&a.ID, &a.Username, &a.Asset, &a.CredentialType, &a.Privileged, &a.Status, &a.HasSecret,
				&a.SecretUpdatedAt, &a.CreatedAt, &a.LastUsedAt)
			return a, err
		})
		if err != nil {
			return err
		}
		if len(items) > limit {
			items = items[:limit]
			page.Next = items[limit-1].ID.String()
		}
		page.Items = append(page.Items, items...)
		return nil
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	write(w, http.StatusOK, page)
}
