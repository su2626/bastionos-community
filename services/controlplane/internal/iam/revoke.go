// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// RevokeConnectionTokens revokes what a user's console sessions handed out
// and that outlives them: the database connection tokens still valid, in
// every organization, and the terminal tickets not yet redeemed. It runs
// in the transaction that revokes the sessions (a password reset, a
// second-factor reset, a disabled user), so that a stolen session leaves
// nothing behind. Both tables are tenant-scoped: the organization scope is
// switched for each organization, then put back.
func RevokeConnectionTokens(ctx context.Context, tx pgx.Tx, user uuid.UUID, now time.Time) (tokens, tickets int64, err error) {
	var prev string
	if err := tx.QueryRow(ctx, "SELECT coalesce(current_setting('bastionos.org_id', true), '')").Scan(&prev); err != nil {
		return 0, 0, err
	}
	// Every organization, whatever its status and the user's memberships
	// today: a token of a disabled organization or of a removed member
	// would come back with them.
	rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
	if err != nil {
		return 0, 0, err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, 0, err
	}
	const scope = "SELECT set_config('bastionos.org_id', $1, true)"
	batch := &pgx.Batch{}
	for _, org := range orgs {
		batch.Queue(scope, org.String())
		batch.Queue(`UPDATE database_tokens SET revoked_at = $3
			WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3`, org, user, now)
		batch.Queue(`DELETE FROM terminal_tickets
			WHERE org_id = $1 AND user_id = $2 AND used_at IS NULL AND expires_at > $3`, org, user, now)
	}
	batch.Queue(scope, prev)
	res := tx.SendBatch(ctx, batch)
	for range orgs {
		if _, err = res.Exec(); err != nil {
			break
		}
		var tag, deleted pgconn.CommandTag
		if tag, err = res.Exec(); err != nil {
			break
		}
		if deleted, err = res.Exec(); err != nil {
			break
		}
		tokens += tag.RowsAffected()
		tickets += deleted.RowsAffected()
	}
	if err == nil {
		_, err = res.Exec()
	}
	if cerr := res.Close(); err == nil {
		err = cerr
	}
	return tokens, tickets, err
}

// RevokeOrgConnectionTokens is RevokeConnectionTokens for one organization:
// it revokes user's database connection tokens of org still valid and
// deletes their terminal tickets of org not yet redeemed. tx is scoped to
// org. It runs when the user leaves the organization, so that the tokens
// do not come back if the user is made a member again before they expire.
// Their console sessions are kept: they belong to the installation.
func RevokeOrgConnectionTokens(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, now time.Time) (tokens, tickets int64, err error) {
	tag, err := tx.Exec(ctx, `UPDATE database_tokens SET revoked_at = $3
		WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3`, org, user, now)
	if err != nil {
		return 0, 0, err
	}
	deleted, err := tx.Exec(ctx, `DELETE FROM terminal_tickets
		WHERE org_id = $1 AND user_id = $2 AND used_at IS NULL AND expires_at > $3`, org, user, now)
	if err != nil {
		return 0, 0, err
	}
	return tag.RowsAffected(), deleted.RowsAffected(), nil
}
