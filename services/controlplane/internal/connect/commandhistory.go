// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// The command history of an organization (EP-AUD-02): every command
// record of every connection, newest first, with who ran it and where.
// The per-connection list (Commands) reads the same rows.

// CommandsExported is audited when the command history is exported.
const CommandsExported = "bastionos.audit.session.commands.exported/v1"

// Decisions a history search can ask for.
const (
	// DecisionAccepted is every command no policy refused: it ran.
	DecisionAccepted = "accepted"
	// DecisionDenied is the commands a policy refused, or a review did not
	// approve: they never ran.
	DecisionDenied = "denied"
	// DecisionAlert is the commands a policy let through and flagged.
	DecisionAlert = "alert"
)

const (
	// MaxCommandFilter bounds each text filter of a search.
	MaxCommandFilter = 200
	// MaxCommandTotal is the most matches a search counts: beyond it the
	// total is only known to be larger.
	MaxCommandTotal = 10000
	// MaxCommandExport is the most rows one export holds.
	MaxCommandExport = 50000
)

// ErrCommandFilter means a history filter is not usable.
var ErrCommandFilter = errors.New("invalid command filter")

// CommandFilter narrows the history; the zero value matches everything.
// Text filters are substrings, ignoring case.
type CommandFilter struct {
	Query    string    // of the command
	User     string    // of the username or display name of who ran or typed it
	Asset    string    // of the asset's name or address
	Account  string    // of the account's username
	Protocol string    // exact, "" for any
	Decision string    // DecisionAccepted, DecisionDenied, DecisionAlert or ""
	From     time.Time // started at or after, zero for no bound
	Until    time.Time // started before, zero for no bound
	// Broadcast keeps the commands of one broadcast (ADR-0148), nil any.
	Broadcast *uuid.UUID
	// Ascending lists the oldest first.
	Ascending bool
	// Within, when not nil, keeps the commands of the connections of these
	// users: the supervision scope of who asks (ADR-0069). It is not part
	// of what the caller chose, and is not audited with an export.
	Within []uuid.UUID
}

func (f CommandFilter) valid() bool {
	for _, s := range []string{f.Query, f.User, f.Asset, f.Account} {
		if len(s) > MaxCommandFilter || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return false
		}
	}
	if len(f.Protocol) > 20 || strings.ContainsRune(f.Protocol, 0) {
		return false
	}
	switch f.Decision {
	case "", DecisionAccepted, DecisionDenied, DecisionAlert:
	default:
		return false
	}
	return f.From.IsZero() || f.Until.IsZero() || f.From.Before(f.Until)
}

// CommandCursor is the last row of a page of the history.
type CommandCursor struct {
	At time.Time
	ID uuid.UUID
}

// Encode returns the opaque API cursor.
func (c CommandCursor) Encode() string {
	var b [24]byte
	binary.BigEndian.PutUint64(b[:8], uint64(c.At.UnixMicro())) //nolint:gosec // round trip of an int64
	copy(b[8:], c.ID[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// DecodeCommandCursor parses a cursor produced by Encode.
func DecodeCommandCursor(s string) (CommandCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 24 {
		return CommandCursor{}, ErrCommandFilter
	}
	return CommandCursor{
		At: time.UnixMicro(int64(binary.BigEndian.Uint64(b[:8]))).UTC(), //nolint:gosec // round trip of an int64
		ID: uuid.UUID(b[8:]),
	}, nil
}

// Typist is an invitee of a shared connection who typed in a line.
type Typist struct {
	ID       uuid.UUID
	Username string
}

// CommandRecord is a command with the connection it was observed on.
type CommandRecord struct {
	Command
	User         uuid.UUID
	Username     string
	UserDisplay  string
	Asset        uuid.UUID
	AssetName    string
	AssetAddress string
	Account      uuid.UUID
	AccountName  string
	Protocol     string
	// Typists names TypedBy, in the same order; an invitee whose user
	// is gone has an empty username.
	Typists []Typist
}

// CommandHistory is one page of a search.
type CommandHistory struct {
	Items []CommandRecord
	Next  string
	// Total counts the matches, up to MaxCommandTotal; TotalExact is
	// false when there are more.
	Total      int
	TotalExact bool
}

const historyColumns = `cm.id, cm.connection_id, cm.channel, cm.source, cm.command, cm.redacted, cm.truncated, cm.exit_status,
	cm.started_at, cm.ended_at, cm.recorded_at, cm.policy_id, cm.policy_name, cm.policy_version, cm.policy_action,
	coalesce(cm.typed_by, '{}'), cm.review_id, ` + reviewStatusSQL + `, cm.broadcast,
	ARRAY(SELECT coalesce(t.username, g.guest_name || ' (guest)', '') FROM unnest(cm.typed_by) WITH ORDINALITY x(id, n)
	  LEFT JOIN users t ON t.id = x.id
	  LEFT JOIN connection_shares g ON g.org_id = cm.org_id AND g.id = x.id AND g.user_id IS NULL ORDER BY x.n),
	c.user_id, coalesce(u.username, ''), coalesce(u.display_name, ''), c.asset_id, coalesce(a.name, ''),
	coalesce(a.address, ''), c.account_id, coalesce(ac.username, ''), c.protocol`

const historyFrom = ` FROM commands cm
	JOIN connections c ON c.org_id = cm.org_id AND c.id = cm.connection_id
	LEFT JOIN users u ON u.id = c.user_id
	LEFT JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
	LEFT JOIN history_accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id`

// historyWhere is the condition of f, with its arguments ($1 is the
// organization).
func historyWhere(org uuid.UUID, f CommandFilter) (string, []any) {
	where := "cm.org_id = $1"
	args := []any{org}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	has := func(column, p string) string { return "strpos(lower(" + column + "), lower(" + p + ")) > 0" }
	if f.Query != "" {
		where += " AND " + has("cm.command", arg(f.Query))
	}
	if f.User != "" {
		p := arg(f.User)
		// Who ran the connection, or an invitee who typed the line.
		where += " AND (" + has("u.username", p) + " OR " + has("u.display_name", p) +
			` OR EXISTS (SELECT 1 FROM users t WHERE t.id = ANY(cm.typed_by) AND (` + has("t.username", p) + " OR " + has("t.display_name", p) + "))" +
			` OR EXISTS (SELECT 1 FROM connection_shares g WHERE g.org_id = cm.org_id AND g.id = ANY(cm.typed_by) AND g.user_id IS NULL AND ` +
			has("g.guest_name", p) + "))"
	}
	if f.Asset != "" {
		p := arg(f.Asset)
		where += " AND (" + has("a.name", p) + " OR " + has("a.address", p) + ")"
	}
	if f.Account != "" {
		where += " AND " + has("ac.username", arg(f.Account))
	}
	if f.Protocol != "" {
		where += " AND c.protocol = " + arg(f.Protocol)
	}
	switch f.Decision {
	case DecisionAccepted:
		where += " AND NOT coalesce(" + refusedSQL + ", false)"
	case DecisionDenied:
		where += " AND " + refusedSQL
	case DecisionAlert:
		where += " AND cm.policy_action = 'alert'"
	}
	if f.Broadcast != nil {
		where += " AND cm.broadcast = " + arg(*f.Broadcast)
	}
	if !f.From.IsZero() {
		where += " AND cm.started_at >= " + arg(f.From)
	}
	if !f.Until.IsZero() {
		where += " AND cm.started_at < " + arg(f.Until)
	}
	if f.Within != nil {
		where += " AND c.user_id = ANY(" + arg(f.Within) + ")"
	}
	return where, args
}

func historyOrder(f CommandFilter) string {
	if f.Ascending {
		return " ORDER BY cm.started_at, cm.id"
	}
	return " ORDER BY cm.started_at DESC, cm.id DESC"
}

func scanRecord(row pgx.CollectableRow) (CommandRecord, error) {
	var r CommandRecord
	var pid *uuid.UUID
	var pname, paction *string
	var pversion *int
	var typists []string
	err := row.Scan(&r.ID, &r.Connection, &r.Channel, &r.Source, &r.Command.Command, &r.Redacted, &r.Truncated, &r.ExitStatus,
		&r.StartedAt, &r.EndedAt, &r.RecordedAt, &pid, &pname, &pversion, &paction, &r.TypedBy, &r.ReviewID, &r.ReviewStatus, &r.Broadcast, &typists,
		&r.User, &r.Username, &r.UserDisplay, &r.Asset, &r.AssetName, &r.AssetAddress, &r.Account, &r.AccountName, &r.Protocol)
	if err == nil && pid != nil && pname != nil && pversion != nil && paction != nil {
		r.Policy = &PolicyRef{ID: *pid, Name: *pname, Version: *pversion, Action: *paction}
	}
	for i, t := range r.TypedBy {
		if i < len(typists) {
			r.Typists = append(r.Typists, Typist{ID: t, Username: typists[i]})
		}
	}
	return r, err
}

// SearchCommands returns one page of the organization's command history
// narrowed by f, after the row at (zero: from the start), with the number
// of matches.
func (s *Service) SearchCommands(ctx context.Context, org uuid.UUID, f CommandFilter, at CommandCursor, limit int) (CommandHistory, error) {
	var h CommandHistory
	if !f.valid() {
		return h, ErrCommandFilter
	}
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	where, args := historyWhere(org, f)
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM (SELECT 1"+historyFrom+" WHERE "+where+ // #nosec G202 -- constant fragments of historyWhere, values bound
			fmt.Sprintf(" LIMIT %d) n", MaxCommandTotal+1), args...).Scan(&h.Total); err != nil {
			return err
		}
		if h.TotalExact = h.Total <= MaxCommandTotal; !h.TotalExact {
			h.Total = MaxCommandTotal
		}
		page, pargs := where, args
		if at.ID != uuid.Nil {
			cmp := "<"
			if f.Ascending {
				cmp = ">"
			}
			pargs = append(append([]any(nil), args...), at.At, at.ID)
			page += fmt.Sprintf(" AND (cm.started_at, cm.id) %s ($%d, $%d)", cmp, len(pargs)-1, len(pargs))
		}
		rows, err := tx.Query(ctx, "SELECT "+historyColumns+historyFrom+" WHERE "+page+historyOrder(f)+ // #nosec G202 -- constant fragments of historyWhere and historyOrder, values bound
			fmt.Sprintf(" LIMIT %d", limit+1), pargs...)
		if err != nil {
			return err
		}
		if h.Items, err = pgx.CollectRows(rows, scanRecord); err != nil {
			return err
		}
		if len(h.Items) > limit {
			h.Items = h.Items[:limit]
			last := h.Items[limit-1]
			h.Next = CommandCursor{At: last.StartedAt, ID: last.ID}.Encode()
		}
		return nil
	})
	return h, err
}

// ExportCommands audits that by exports the history narrowed by f, then
// calls begin once, saying whether there are more matches than
// MaxCommandExport, and gives each match to row, in the order of f, at
// most MaxCommandExport of them. It stops at the first error of begin or
// row.
//
// The audit event is committed before anything is delivered: a reader who
// cuts the download half-way has still exported, and the organization's
// audit chain is not held while a slow client reads.
func (s *Service) ExportCommands(ctx context.Context, org uuid.UUID, f CommandFilter, by iam.User, session uuid.UUID,
	begin func(truncated bool) error, row func(CommandRecord) error) error {
	if !f.valid() {
		return ErrCommandFilter
	}
	where, args := historyWhere(org, f)
	var total int
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM (SELECT 1"+historyFrom+" WHERE "+where+ // #nosec G202 -- constant fragments of historyWhere, values bound
			fmt.Sprintf(" LIMIT %d) n", MaxCommandExport+1), args...).Scan(&total); err != nil {
			return err
		}
		actor := audit.UserActor(by.ID, by.Username)
		data := map[string]any{"format": "csv", "rows": min(total, MaxCommandExport), "truncated": total > MaxCommandExport}
		for k, v := range map[string]string{"q": f.Query, "user": f.User, "asset": f.Asset, "account": f.Account,
			"protocol": f.Protocol, "decision": f.Decision} {
			if v != "" {
				data[k] = v
			}
		}
		if f.Broadcast != nil {
			data["broadcast"] = f.Broadcast.String()
		}
		if !f.From.IsZero() {
			data["from"] = f.From.UTC().Format(time.RFC3339)
		}
		if !f.Until.IsZero() {
			data["until"] = f.Until.UTC().Format(time.RFC3339)
		}
		ev := audit.Event{Schema: CommandsExported, Org: org, Actor: &actor, Outcome: audit.Success, Data: data}
		if session != uuid.Nil {
			ev.SessionID = session.String()
		}
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return err
	}
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := begin(total > MaxCommandExport); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+historyColumns+historyFrom+" WHERE "+where+historyOrder(f)+ // #nosec G202 -- constant fragments of historyWhere and historyOrder, values bound
			fmt.Sprintf(" LIMIT %d", MaxCommandExport), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRecord(rows)
			if err != nil {
				return err
			}
			if err := row(r); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}
