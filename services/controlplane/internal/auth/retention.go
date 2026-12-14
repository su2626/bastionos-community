// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Retention of console sessions (ADR-0126). A session row is kept after
// it ends, for the audit trail (migration 0003); the audit retention job
// removes the ones that ended before its cut, as it removes the events.

// SessionPurge is what one purge of console sessions found and did.
type SessionPurge struct {
	// Due is how many sessions ended before the cut.
	Due int64 `json:"due"`
	// Kept is how many of them are kept because a record still names
	// them: a terminal ticket, an ad hoc run, a monitor or a share join.
	Kept int64 `json:"kept"`
	// Purged is how many were deleted (0 without apply).
	Purged int64 `json:"purged"`
}

// sessionReferences are the tenant tables whose rows name a console
// session without ON DELETE CASCADE. A session one of them names is kept:
// the record it belongs to is history, with its own retention.
var sessionReferences = []string{"terminal_tickets", "adhoc_runs", "connection_monitors", "connection_share_joins"}

// endedBefore is the SQL condition of a session that ended before $1:
// revoked, past its lifetime, or past its idle limit.
const endedBefore = `(revoked_at < $1 OR expires_at < $1 OR idle_expires_at < $1)`

// sEndedBefore is endedBefore on the sessions aliased s.
const sEndedBefore = `(s.revoked_at < $1 OR s.expires_at < $1 OR s.idle_expires_at < $1)`

// PurgeSessions deletes the console sessions that ended before before,
// except those a record still names. It needs the schema owner's login
// (db opened by the retention job): the application role deletes no
// session. With apply false it only counts.
func PurgeSessions(ctx context.Context, db *store.DB, before time.Time, apply bool) (SessionPurge, error) {
	var out SessionPurge
	err := db.InSystemAsOwner(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE "+endedBefore, before).Scan(&out.Due); err != nil {
			return err
		}
		if out.Due == 0 {
			return nil
		}
		// The tenant tables show only the rows of the organization in
		// scope: read each organization's references in turn.
		var orgs []uuid.UUID
		rows, err := tx.Query(ctx, "SELECT id FROM organizations")
		if err != nil {
			return err
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			orgs = append(orgs, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		kept := map[uuid.UUID]struct{}{}
		for _, org := range orgs {
			if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", org.String()); err != nil {
				return err
			}
			for _, table := range sessionReferences {
				rows, err := tx.Query(ctx, `SELECT DISTINCT r.session_id FROM `+table+` r
					JOIN sessions s ON s.id = r.session_id WHERE `+sEndedBefore, before)
				if err != nil {
					return err
				}
				for rows.Next() {
					var id uuid.UUID
					if err := rows.Scan(&id); err != nil {
						rows.Close()
						return err
					}
					kept[id] = struct{}{}
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', '', true)"); err != nil {
			return err
		}
		out.Kept = int64(len(kept))
		if !apply {
			return nil
		}
		ids := make([]uuid.UUID, 0, len(kept))
		for id := range kept {
			ids = append(ids, id)
		}
		// A session that ended stays ended: nothing can name it after
		// this transaction read the references.
		tag, err := tx.Exec(ctx, "DELETE FROM sessions WHERE "+endedBefore+" AND NOT (id = ANY($2))", before, ids)
		if err != nil {
			return err
		}
		out.Purged = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return SessionPurge{}, err
	}
	return out, nil
}
