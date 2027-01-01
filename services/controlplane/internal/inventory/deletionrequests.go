// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Deletion requests (ADR-0165). Whoever sees an asset may ask for its
// deletion, once at a time; somebody else approves it, and the approval
// deletes it (ApproveDeletion). Nothing else deletes an asset.

// Deletion request statuses.
const (
	DeletionPending   = "pending"
	DeletionApproved  = "approved"
	DeletionDenied    = "denied"
	DeletionCancelled = "cancelled"
)

// Errors of deletion requests.
var (
	// ErrDeletionRequested: a request for the asset is already pending.
	ErrDeletionRequested = errors.New("the deletion of the asset is already requested")
	// ErrRequestDecided: the request is no longer pending.
	ErrRequestDecided = errors.New("the deletion request is already decided")
	// ErrOwnRequest: nobody decides their own request; they cancel it.
	ErrOwnRequest = errors.New("one's own deletion request")
	// ErrNotOwnRequest: only who asked cancels a request.
	ErrNotOwnRequest = errors.New("somebody else's deletion request")
)

// DeletionRequest asks for the deletion of an asset.
type DeletionRequest struct {
	ID        uuid.UUID
	Org       uuid.UUID
	Asset     uuid.UUID
	AssetName string
	// AssetStatus is the asset's status now, "" once it is deleted.
	AssetStatus string
	RequestedBy uuid.UUID
	Requester   string
	Reason      string
	Erase       bool
	Status      string
	CreatedAt   time.Time
	DecidedAt   *time.Time
	DecidedBy   *uuid.UUID
	Decider     string
	Comment     string
	// SelfApproved: approved by who asked, nobody else being able to.
	SelfApproved bool
}

const deletionRequestSelect = `SELECT r.id, r.org_id, r.asset_id, r.asset_name, coalesce(a.status, ''), r.requested_by, coalesce(u.username, ''),
		r.reason, r.erase, r.status, r.created_at, r.decided_at, r.decided_by, coalesce(d.username, ''), r.comment, r.self_approved
	FROM asset_deletion_requests r
	LEFT JOIN assets a ON a.org_id = r.org_id AND a.id = r.asset_id
	LEFT JOIN users u ON u.id = r.requested_by
	LEFT JOIN users d ON d.id = r.decided_by`

func scanDeletionRequest(row pgx.CollectableRow) (DeletionRequest, error) {
	var r DeletionRequest
	err := row.Scan(&r.ID, &r.Org, &r.Asset, &r.AssetName, &r.AssetStatus, &r.RequestedBy, &r.Requester, &r.Reason, &r.Erase,
		&r.Status, &r.CreatedAt, &r.DecidedAt, &r.DecidedBy, &r.Decider, &r.Comment, &r.SelfApproved)
	return r, err
}

func deletionRequest(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, lock bool) (DeletionRequest, error) {
	q := deletionRequestSelect + " WHERE r.org_id = $1 AND r.id = $2"
	if lock {
		q += " FOR UPDATE OF r"
	}
	rows, err := tx.Query(ctx, q, org, id)
	if err != nil {
		return DeletionRequest{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanDeletionRequest)
}

// cleanText trims a reason or a comment: at most 1,000 characters.
func cleanText(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, utf8.ValidString(s) && utf8.RuneCountInString(s) <= 1000 && !strings.ContainsRune(s, 0)
}

// RequestDeletion asks for the deletion of an asset as by, with its
// history when erase is true. It answers ErrDeletionRequested while
// another request for it is pending.
func (s *Store) RequestDeletion(ctx context.Context, org, asset, by uuid.UUID, reason string, erase bool) (DeletionRequest, error) {
	reason, ok := cleanText(reason)
	if !ok || reason == "" {
		return DeletionRequest{}, iam.ErrInvalid
	}
	var out DeletionRequest
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		// Locked: two requests at once, or one during the deletion, wait.
		var name string
		if err := tx.QueryRow(ctx, "SELECT name FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, asset).Scan(&name); err != nil {
			return err
		}
		var pending bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM asset_deletion_requests WHERE org_id = $1 AND asset_id = $2 AND status = 'pending')",
			org, asset).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return ErrDeletionRequested
		}
		id := newID()
		if _, err := tx.Exec(ctx, `INSERT INTO asset_deletion_requests (id, org_id, asset_id, asset_name, requested_by, reason, erase, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, org, asset, name, by, reason, erase, now()); err != nil {
			return err
		}
		if err := changed(ctx, tx, org, "asset_deletion_request", "create", id, map[string]any{
			"asset_id": asset.String(), "asset": name, "reason": reason, "erase_history": erase}); err != nil {
			return err
		}
		var err error
		out, err = deletionRequest(ctx, tx, org, id, false)
		return err
	})
	return out, err
}

// DeletionRequest returns a request.
func (s *Store) DeletionRequest(ctx context.Context, org, id uuid.UUID) (DeletionRequest, error) {
	var out DeletionRequest
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		out, err = deletionRequest(ctx, tx, org, id, false)
		return err
	})
	return out, err
}

// DeletionRequestFilter narrows a list of requests; zero fields do not.
type DeletionRequestFilter struct {
	Status string
	// By is who asked.
	By uuid.UUID
	// NotBy leaves out who asked.
	NotBy uuid.UUID
}

// ValidDeletionStatus reports whether s narrows a list ("" for none).
func ValidDeletionStatus(s string) bool {
	switch s {
	case "", DeletionPending, DeletionApproved, DeletionDenied, DeletionCancelled:
		return true
	}
	return false
}

// DeletionRequests lists requests, newest first.
func (s *Store) DeletionRequests(ctx context.Context, org uuid.UUID, f DeletionRequestFilter, p iam.Page) ([]DeletionRequest, string, error) {
	limit := limitOf(p)
	var out []DeletionRequest
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deletionRequestSelect+` WHERE r.org_id = $1
			AND ($2::uuid IS NULL OR r.id < $2) AND ($3 = '' OR r.status = $3)
			AND ($4::uuid IS NULL OR r.requested_by = $4) AND ($5::uuid IS NULL OR r.requested_by <> $5)
			ORDER BY r.id DESC LIMIT $6`, org, nullID(p.After), f.Status, nullID(f.By), nullID(f.NotBy), limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanDeletionRequest)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(r DeletionRequest) uuid.UUID { return r.ID })
	return out, next, nil
}

// PendingDeletions returns the pending request of each of assets that has
// one, as viewer may see it: an external member (ADR-0043) is not told who
// asked.
func (s *Store) PendingDeletions(ctx context.Context, org, viewer uuid.UUID, assets []uuid.UUID) (map[uuid.UUID]DeletionRequest, error) {
	out := map[uuid.UUID]DeletionRequest{}
	if len(assets) == 0 {
		return out, nil
	}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deletionRequestSelect+" WHERE r.org_id = $1 AND r.asset_id = ANY($2) AND r.status = 'pending'", org, assets)
		if err != nil {
			return err
		}
		pending, err := pgx.CollectRows(rows, scanDeletionRequest)
		if err != nil || len(pending) == 0 {
			return err
		}
		var external bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 AND external)", org, viewer).Scan(&external); err != nil {
			return err
		}
		for _, r := range pending {
			if external && r.RequestedBy != viewer {
				r.Requester = ""
			}
			out[r.Asset] = r
		}
		return nil
	})
	return out, err
}

// decideDeletion records the end of a pending request the caller locked,
// and audits it.
func decideDeletion(ctx context.Context, tx pgx.Tx, r DeletionRequest, status string, by uuid.UUID, comment string) error {
	self := status == DeletionApproved && by == r.RequestedBy
	if _, err := tx.Exec(ctx, `UPDATE asset_deletion_requests SET status = $3, decided_at = $4, decided_by = $5, comment = $6, self_approved = $7
		WHERE org_id = $1 AND id = $2`, r.Org, r.ID, status, now(), by, comment, self); err != nil {
		return err
	}
	extra := map[string]any{"asset_id": r.Asset.String(), "asset": r.AssetName, "erase_history": r.Erase,
		"requested_by": r.RequestedBy.String(), "requested_by_username": r.Requester}
	if comment != "" {
		extra["comment"] = comment
	}
	if self {
		// Nobody else could approve it.
		extra["self_approved"] = true
	}
	action := map[string]string{DeletionApproved: "approve", DeletionDenied: "deny", DeletionCancelled: "cancel"}[status]
	return changed(ctx, tx, r.Org, "asset_deletion_request", action, r.ID, extra)
}

func (s *Store) closeDeletion(ctx context.Context, org, id uuid.UUID, status string, by uuid.UUID, comment string, allowed func(DeletionRequest) error) (DeletionRequest, error) {
	var out DeletionRequest
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		r, err := deletionRequest(ctx, tx, org, id, true)
		if err != nil {
			return err
		}
		if err := allowed(r); err != nil {
			return err
		}
		if r.Status != DeletionPending {
			return ErrRequestDecided
		}
		if err := decideDeletion(ctx, tx, r, status, by, comment); err != nil {
			return err
		}
		out, err = deletionRequest(ctx, tx, org, id, false)
		return err
	})
	return out, err
}

// DenyDeletion refuses a pending request as by, who did not make it; a
// comment tells why. The asset stays.
func (s *Store) DenyDeletion(ctx context.Context, org, id, by uuid.UUID, comment string) (DeletionRequest, error) {
	comment, ok := cleanText(comment)
	if !ok || comment == "" {
		return DeletionRequest{}, iam.ErrInvalid
	}
	return s.closeDeletion(ctx, org, id, DeletionDenied, by, comment, func(r DeletionRequest) error {
		if r.RequestedBy == by {
			return ErrOwnRequest
		}
		return nil
	})
}

// CancelDeletion takes back a pending request of by.
func (s *Store) CancelDeletion(ctx context.Context, org, id, by uuid.UUID) (DeletionRequest, error) {
	return s.closeDeletion(ctx, org, id, DeletionCancelled, by, "", func(r DeletionRequest) error {
		if r.RequestedBy != by {
			return ErrNotOwnRequest
		}
		return nil
	})
}
