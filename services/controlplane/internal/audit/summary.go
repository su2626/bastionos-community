// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// MaxSummaryDays is the longest period Summarize counts.
const MaxSummaryDays = 31

// SummaryCounts are the events of one kind that an auditor watches.
type SummaryCounts struct {
	Sessions        int
	Commands        int
	CommandsRefused int
	Transfers       int
	AccessDenied    int
	Logins          int
	LoginsFailed    int
	AdminChanges    int
	Events          int
}

// SummaryDay is one calendar day of a summary.
type SummaryDay struct {
	Day time.Time
	SummaryCounts
}

// ActorCount is an actor and the sessions they opened.
type ActorCount struct {
	ID       string
	Display  string
	Sessions int
	Refused  int
}

// Summary is what the audit dashboard shows (EP-AUD-02): the events of
// each kind per day, their totals, and the actors who opened the most
// sessions.
type Summary struct {
	Days   []SummaryDay
	Totals SummaryCounts
	Top    []ActorCount
}

// fileStarted is the outcome of a file operation's first report.
const fileStarted = "started"

// add counts n events of schema with outcome.
func (c *SummaryCounts) add(schema, outcome string, n int) {
	failed := outcome == Failure
	c.Events += n
	switch {
	case schema == "bastionos.audit.session.started/v1":
		c.Sessions += n
	case schema == "bastionos.audit.session.command/v1":
		c.Commands += n
		if failed {
			c.CommandsRefused += n
		}
	case InCategory(schema, "transfer"):
		// A file operation is reported when it starts and again when it
		// ends, under the same transfer ID: only the end counts.
		if outcome != fileStarted {
			c.Transfers += n
		}
	case schema == "bastionos.audit.access.decision/v1":
		if failed {
			c.AccessDenied += n
		}
	case schema == LoginSucceeded:
		c.Logins += n
	case schema == LoginFailed:
		c.LoginsFailed += n
	case schema == AdminChange:
		c.AdminChanges += n
	}
}

func (c *SummaryCounts) plus(o SummaryCounts) {
	c.Sessions += o.Sessions
	c.Commands += o.Commands
	c.CommandsRefused += o.CommandsRefused
	c.Transfers += o.Transfers
	c.AccessDenied += o.AccessDenied
	c.Logins += o.Logins
	c.LoginsFailed += o.LoginsFailed
	c.AdminChanges += o.AdminChanges
	c.Events += o.Events
}

// Summarize counts org's events over the last days days, today included,
// per calendar day in loc, and names the six actors who opened the most
// sessions (with their refused commands).
func Summarize(ctx context.Context, db *store.DB, org uuid.UUID, days int, loc *time.Location, now time.Time) (Summary, error) {
	days = max(1, min(days, MaxSummaryDays))
	y, m, d := now.In(loc).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, loc)
	from := today.AddDate(0, 0, -(days - 1))
	out := Summary{Days: make([]SummaryDay, days), Top: []ActorCount{}}
	for i := range out.Days {
		out.Days[i].Day = from.AddDate(0, 0, i)
	}
	err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// One row per day (in loc), schema and outcome: the outcome is in
		// the envelope only, and read for the kinds that need it.
		rows, err := tx.Query(ctx, `SELECT (time AT TIME ZONE $3)::date, schema,
				CASE WHEN schema IN ('bastionos.audit.session.command/v1', 'bastionos.audit.access.decision/v1')
					THEN convert_from(envelope, 'UTF8')::jsonb->>'outcome'
				WHEN schema = 'bastionos.audit.transfer.file/v1'
					THEN coalesce(convert_from(envelope, 'UTF8')::jsonb->'data'->>'outcome', '') ELSE '' END, count(*)
			FROM audit_events WHERE org_id = $1 AND time >= $2 GROUP BY 1, 2, 3`, org, from, loc.String())
		if err != nil {
			return err
		}
		var day time.Time
		var schema, outcome string
		var n int
		if _, err = pgx.ForEachRow(rows, []any{&day, &schema, &outcome, &n}, func() error {
			for i := range out.Days {
				dy, dm, dd := out.Days[i].Day.Date()
				if day.Year() == dy && day.Month() == dm && day.Day() == dd {
					out.Days[i].add(schema, outcome, n)
					break
				}
			}
			return nil
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT e->'actor'->>'id', max(e->'actor'->>'display'),
				count(*) FILTER (WHERE schema = 'bastionos.audit.session.started/v1'),
				count(*) FILTER (WHERE schema = 'bastionos.audit.session.command/v1' AND e->>'outcome' = 'failure')
			FROM (SELECT schema, convert_from(envelope, 'UTF8')::jsonb AS e FROM audit_events
				WHERE org_id = $1 AND time >= $2
				AND schema IN ('bastionos.audit.session.started/v1', 'bastionos.audit.session.command/v1')) x
			WHERE e->'actor'->>'id' IS NOT NULL
			GROUP BY 1 HAVING count(*) FILTER (WHERE schema = 'bastionos.audit.session.started/v1') > 0
			ORDER BY 3 DESC, 2 LIMIT 6`, org, from)
		if err != nil {
			return err
		}
		out.Top, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ActorCount, error) {
			var a ActorCount
			var display *string
			err := r.Scan(&a.ID, &display, &a.Sessions, &a.Refused)
			if display != nil {
				a.Display = *display
			}
			return a, err
		})
		return err
	})
	for _, d := range out.Days {
		out.Totals.plus(d.SummaryCounts)
	}
	return out, err
}
