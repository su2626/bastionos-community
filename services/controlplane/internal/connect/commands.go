// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Command records (EP-SSH-06, ADR-0025). The gateway reports what a
// session channel runs: the command of an "exec" request, and each line
// the user entered at a terminal as it was displayed. The exit status of
// an "exec" command comes later, in a report with the same ID.

// SessionCommand is audited for each recorded command.
const SessionCommand = "bastionos.audit.session.command/v1"

// Sources of a command.
const (
	SourceExec     = "exec"
	SourceTerminal = "terminal"
	// SourceSQL is a statement of a database client (ADR-0032).
	SourceSQL = "sql"
	// SourceRedis is a command of a Redis or Valkey client (ADR-0060).
	SourceRedis = "redis"
	// SourceMongoDB is a command of a MongoDB client (ADR-0064).
	SourceMongoDB = "mongodb"
	// SourceKubernetes is a request of a Kubernetes client, as the gateway
	// renders it (ADR-0072).
	SourceKubernetes = "kubernetes"
)

// MaxCommandBatch is the most commands one report holds; MaxCommandBytes
// the longest command.
const (
	MaxCommandBatch = 100
	MaxCommandBytes = 4096
)

// ErrCommandInvalid means a gateway's report does not describe commands.
var ErrCommandInvalid = errors.New("invalid command report")

// PolicyRef is the command policy that decided a command (ADR-0034), as
// it was when the gateway applied it.
type PolicyRef struct {
	ID      uuid.UUID
	Name    string
	Version int
	Action  string // cmdpolicy.ActionAllow, ActionDeny, ActionAlert or ActionReview
}

func (p *PolicyRef) valid() bool {
	return p == nil || (p.ID != uuid.Nil && p.Name != "" && len([]rune(p.Name)) <= 128 && utf8.ValidString(p.Name) &&
		p.Version >= 1 && cmdpolicy.ValidateAction(p.Action))
}

// Command is one command observed on a session channel.
type Command struct {
	ID         uuid.UUID
	Connection uuid.UUID
	Channel    int
	Source     string
	Command    string
	Redacted   bool
	Truncated  bool
	ExitStatus *int
	StartedAt  time.Time
	EndedAt    *time.Time
	RecordedAt time.Time
	// Policy is the command policy that matched, nil when none did. A
	// command a policy denied never ran.
	Policy *PolicyRef
	// TypedBy are the invitees of a shared connection who typed in the
	// line (ADR-0037); empty when only its user did.
	TypedBy []uuid.UUID
	// ReviewID is the review a review policy held the command for
	// (ADR-0076); nil when it was not held (a review policy's command
	// without one was refused). ReviewStatus is its status as read back.
	ReviewID     *uuid.UUID
	ReviewStatus string
	// Broadcast is the broadcast the web terminal was in when the line was
	// entered (ADR-0148): the keys went to other terminals too, each
	// checked there. Nil otherwise.
	Broadcast *uuid.UUID
}

// MaxTypedBy is the most invitees a command names.
const MaxTypedBy = 16

// Denied reports whether a policy refused c: a deny policy, or a review
// policy whose review did not approve it (ADR-0076). It never ran.
func (c Command) Denied() bool {
	if c.Policy == nil {
		return false
	}
	switch c.Policy.Action {
	case cmdpolicy.ActionDeny:
		return true
	case cmdpolicy.ActionReview:
		return c.ReviewID == nil || c.ReviewStatus != ReviewApproved
	}
	return false
}

// refusedSQL is true for the rows of commands cm that a policy refused,
// as Denied.
const refusedSQL = `(cm.policy_action = 'deny' OR (cm.policy_action = 'review' AND NOT EXISTS (SELECT 1 FROM command_reviews cr
	WHERE cr.org_id = cm.org_id AND cr.id = cm.review_id AND cr.status = 'approved')))`

// reviewStatusSQL is the status of the review of commands cm, ” when none.
const reviewStatusSQL = `coalesce((SELECT cr.status FROM command_reviews cr WHERE cr.org_id = cm.org_id AND cr.id = cm.review_id), '')`

func (c Command) valid() bool {
	switch {
	case c.ID == uuid.Nil, c.Channel < 1 || c.Channel > 10000,
		c.Source != SourceExec && c.Source != SourceTerminal && c.Source != SourceSQL && c.Source != SourceRedis && c.Source != SourceMongoDB &&
			c.Source != SourceKubernetes,
		c.Command == "", len(c.Command) > MaxCommandBytes, !utf8.ValidString(c.Command), strings.ContainsRune(c.Command, 0),
		c.StartedAt.IsZero(),
		(c.ExitStatus == nil) != (c.EndedAt == nil),
		!c.Policy.valid(),
		c.ReviewID != nil && (*c.ReviewID == uuid.Nil || c.Policy == nil || c.Policy.Action != cmdpolicy.ActionReview || c.Source != SourceExec && c.Source != SourceTerminal),
		c.Policy != nil && c.ReviewID == nil && (c.Policy.Action == cmdpolicy.ActionDeny || c.Policy.Action == cmdpolicy.ActionReview) && c.ExitStatus != nil,
		len(c.TypedBy) > MaxTypedBy, len(c.TypedBy) > 0 && c.Source != SourceTerminal,
		slices.Contains(c.TypedBy, uuid.Nil),
		c.Broadcast != nil && (*c.Broadcast == uuid.Nil || c.Source != SourceTerminal):
		return false
	case c.ExitStatus != nil && (c.Source != SourceExec || *c.ExitStatus < 0 || *c.ExitStatus > 255 || c.EndedAt.Before(c.StartedAt)):
		return false
	}
	return true
}

// AddCommands records commands reported by the gateway that holds the
// connection, each with its audit event. A command already recorded (a
// retried report) is skipped, except that its exit status is set if it
// had none. It returns once the commands and their events are committed.
//
// Reports of one organization that arrive together are recorded in one
// transaction (see commandGroup), so that they share one turn of the
// organization's audit chain and one commit.
func (s *Service) AddCommands(ctx context.Context, org, id uuid.UUID, gateway string, cs []Command) error {
	if len(cs) == 0 || len(cs) > MaxCommandBatch {
		return ErrCommandInvalid
	}
	for _, c := range cs {
		if !c.valid() {
			return ErrCommandInvalid
		}
	}
	return s.commandGroup.do(ctx, s, commandReport{org: org, conn: id, gateway: gateway, cs: cs})
}

// recordCommands records one report's commands in tx and returns their
// audit events, appended by the caller once every report of the
// transaction has locked its rows.
func (s *Service) recordCommands(ctx context.Context, tx pgx.Tx, r commandReport) ([]audit.Event, error) {
	org, id, cs := r.org, r.conn, r.cs
	var events []audit.Event
	conn, err := lockConn(ctx, tx, org, id, r.gateway)
	if err != nil {
		return nil, err
	}
	if conn.startedAt == nil {
		return nil, ErrState // nothing was relayed
	}
	for _, c := range cs {
		if len(c.TypedBy) > 0 {
			if ok, err := invitees(ctx, tx, org, id, c.TypedBy); err != nil {
				return nil, err
			} else if !ok {
				return nil, ErrCommandInvalid
			}
		}
	}
	var closed []audit.Event // reviews the gateway stopped waiting for
	for i, c := range cs {
		if c.ReviewID == nil {
			continue
		}
		// A held command names a review of this connection and channel;
		// what it decided is read here, not taken from the gateway, and a
		// command it did not approve never ran. A review still pending
		// is one the gateway stopped waiting for: it ends now, so that no
		// later approval reads as if the command had run.
		rv, err := getReview(ctx, tx, org, *c.ReviewID, true)
		if errors.Is(err, ErrNotFound) || (err == nil && (rv.Connection != id || rv.Channel != c.Channel)) {
			return nil, ErrCommandInvalid
		} else if err != nil {
			return nil, err
		}
		status := rv.Status
		if status == ReviewPending {
			status = ReviewExpired
			ev, err := s.reviewClosed(ctx, tx, rv, status, nil, "")
			if err != nil {
				return nil, err
			}
			closed = append(closed, ev)
		}
		cs[i].ReviewStatus = status
		if status != ReviewApproved && c.ExitStatus != nil {
			return nil, ErrCommandInvalid
		}
	}
	for _, c := range cs {
		// The exit status is filled once, on the row of this
		// connection and channel only.
		var inserted bool
		var pid *uuid.UUID
		var pname, paction *string
		var pversion *int
		if c.Policy != nil {
			pid, pname, pversion, paction = &c.Policy.ID, &c.Policy.Name, &c.Policy.Version, &c.Policy.Action
		}
		err := tx.QueryRow(ctx, `INSERT INTO commands (id, org_id, connection_id, channel, source, command, redacted, truncated,
				exit_status, started_at, ended_at, recorded_at, policy_id, policy_name, policy_version, policy_action, typed_by, review_id, broadcast)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
			ON CONFLICT (id) DO UPDATE SET exit_status = EXCLUDED.exit_status, ended_at = EXCLUDED.ended_at
			WHERE commands.exit_status IS NULL AND EXCLUDED.exit_status IS NOT NULL
				AND commands.org_id = EXCLUDED.org_id AND commands.connection_id = EXCLUDED.connection_id
				AND commands.channel = EXCLUDED.channel AND commands.source = EXCLUDED.source
				AND EXCLUDED.ended_at >= commands.started_at
			RETURNING xmax = 0`,
			c.ID, org, id, c.Channel, c.Source, c.Command, c.Redacted, c.Truncated, c.ExitStatus, c.StartedAt, c.EndedAt,
			s.now(), pid, pname, pversion, paction, nullIDs(c.TypedBy), c.ReviewID, c.Broadcast).Scan(&inserted)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // already recorded
		}
		if err != nil {
			return nil, err
		}
		if !inserted {
			continue // the exit status of a recorded command
		}
		data := map[string]any{"command_id": c.ID.String(), "channel": c.Channel, "source": c.Source,
			"command": c.Command}
		if c.Redacted {
			data["redacted"] = true
		}
		if c.Truncated {
			data["truncated"] = true
		}
		if c.ExitStatus != nil {
			data["exit_status"] = *c.ExitStatus
		}
		if len(c.TypedBy) > 0 {
			ids := make([]string, len(c.TypedBy))
			for i, u := range c.TypedBy {
				ids[i] = u.String()
			}
			data["typed_by"] = ids
		}
		if c.Broadcast != nil {
			data["broadcast"] = c.Broadcast.String()
		}
		outcome := audit.Success
		if c.Policy != nil {
			data["policy_id"], data["policy_name"] = c.Policy.ID.String(), c.Policy.Name
			data["policy_version"], data["policy_action"] = c.Policy.Version, c.Policy.Action
			if c.ReviewID != nil {
				data["review_id"], data["review_status"] = c.ReviewID.String(), c.ReviewStatus
			}
			if c.Denied() {
				outcome = audit.Failure
			}
		}
		if events == nil {
			events = append(events, s.sessionEvent(ctx, tx, SessionCommand, org, id, conn, outcome, data))
			continue
		}
		// The same actor and target: no need to look them up again.
		ev := events[0]
		data["connection_id"] = id.String()
		ev.Outcome, ev.Data = outcome, data
		events = append(events, ev)
	}
	return append(closed, events...), nil
}

// Commands returns one page of the commands of a connection, in the order
// the gateway reported them (their IDs are time-ordered). A connection of
// another organization has none.
func (s *Service) Commands(ctx context.Context, org, id uuid.UUID, page iam.Page) ([]Command, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
	var out []Command
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT cm.id, cm.connection_id, cm.channel, cm.source, cm.command, cm.redacted, cm.truncated, cm.exit_status,
				cm.started_at, cm.ended_at, cm.recorded_at, cm.policy_id, cm.policy_name, cm.policy_version, cm.policy_action,
				coalesce(cm.typed_by, '{}'), cm.review_id, `+reviewStatusSQL+`, cm.broadcast
			FROM commands cm WHERE cm.org_id = $1 AND cm.connection_id = $2 AND cm.id > $3 ORDER BY cm.id LIMIT $4`, org, id, page.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Command, error) {
			var c Command
			var pid *uuid.UUID
			var pname, paction *string
			var pversion *int
			err := row.Scan(&c.ID, &c.Connection, &c.Channel, &c.Source, &c.Command, &c.Redacted, &c.Truncated, &c.ExitStatus,
				&c.StartedAt, &c.EndedAt, &c.RecordedAt, &pid, &pname, &pversion, &paction, &c.TypedBy, &c.ReviewID, &c.ReviewStatus, &c.Broadcast)
			if err == nil && pid != nil && pname != nil && pversion != nil && paction != nil {
				c.Policy = &PolicyRef{ID: *pid, Name: *pname, Version: *pversion, Action: *paction}
			}
			return c, err
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}

// nullIDs is ids, or NULL when there are none.
func nullIDs(ids []uuid.UUID) any {
	if len(ids) == 0 {
		return nil
	}
	return ids
}

// invitees reports whether every ID of typedBy is an invitee of
// connection id: a member by their user ID, a guest by their invitation's
// ID (ADR-0123). Only they can have typed in it.
func invitees(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, typedBy []uuid.UUID) (bool, error) {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT coalesce(user_id, id)) FROM connection_shares
		WHERE org_id = $1 AND connection_id = $2
		  AND (user_id = ANY($3) OR (user_id IS NULL AND id = ANY($3)))`, org, id, typedBy).Scan(&n); err != nil {
		return false, err
	}
	return n == len(typedBy), nil
}
