// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Ad hoc commands (ADR-0035). A run is one command sent to several SSH
// accounts from the console. Each target is decided when the run is
// created; the console then asks for terminal tickets of mode ModeExec,
// and each one opens an ordinary connection on which the gateway runs the
// run's command: decided again and audited, recorded, checked against the
// command policies, ended by an administrator like any other.

// ModeExec runs the command of an ad hoc run; it needs the connect action.
const ModeExec = "exec"

// Limits of a run.
const (
	MaxAdhocTargets = 500
	MaxAdhocCommand = 4096
	MaxAdhocTickets = 50
	// AdhocRunCreated is audited for each run.
	AdhocRunCreated = "bastionos.audit.adhoc.run/v1"
)

// Reasons a target is refused.
const (
	AdhocAccessDenied     = "access_denied"
	AdhocActionNotAllowed = "action_not_allowed"
	AdhocCommandPolicy    = "command_policy"
)

// ErrAdhocInvalid is a run whose command or targets are not acceptable.
var ErrAdhocInvalid = fmt.Errorf("%w: a command of 1 to 4,096 bytes and 1 to 500 distinct accounts", iam.ErrInvalid)

// AdhocTarget is one account of a run.
type AdhocTarget struct {
	Account   uuid.UUID
	AssetName string
	Username  string
	// Refused says why the target was refused (AdhocAccessDenied...),
	// "" when it may run; PolicyName names the command policy.
	Refused    string
	PolicyName string
	// Connection is the connection opened for the target, once its
	// ticket is redeemed; Status, Reason and ExitStatus are its state.
	Connection *uuid.UUID
	Status     string
	Reason     string
	ExitStatus *int
}

// AdhocRun is a run and, from GetAdhocRun, its targets.
type AdhocRun struct {
	ID        uuid.UUID
	Org       uuid.UUID
	User      uuid.UUID
	Username  string
	Command   string // secrets redacted
	Redacted  bool
	CreatedAt time.Time
	// Counts of targets: all, refused, opened (a connection was decided).
	Total, RefusedCount, Opened int
	Targets                     []AdhocTarget
}

// validAdhocCommand reports whether command can be run.
func validAdhocCommand(command string) bool {
	return strings.TrimSpace(command) != "" && len(command) <= MaxAdhocCommand && utf8.ValidString(command) &&
		!strings.ContainsRune(command, 0)
}

// CreateAdhocRun records a run of command on accounts of org for user, in
// session. Each account is decided now, as a ticket would be (not
// audited), and checked against the command policies that apply to it:
// the targets refused keep why, the others may be opened. The run itself
// is audited.
func (s *Service) CreateAdhocRun(ctx context.Context, user iam.User, session, org uuid.UUID, command string, accounts []uuid.UUID,
	client netip.Addr) (AdhocRun, error) {
	if !validAdhocCommand(command) || len(accounts) == 0 || len(accounts) > MaxAdhocTargets || !distinctIDs(accounts) {
		return AdhocRun{}, ErrAdhocInvalid
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return AdhocRun{}, err
	}
	run := AdhocRun{ID: uuid.Must(uuid.NewV7()), Org: org, User: user.ID, Username: user.Username, CreatedAt: s.now()}
	run.Command, run.Redacted = cmdpolicy.Redact(command)
	byID := map[uuid.UUID]AdhocTarget{}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ac.id, a.name, ac.username FROM accounts ac
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = 'ssh'
			WHERE ac.org_id = $1 AND ac.id = ANY($2)`, org, accounts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t AdhocTarget
			if err := rows.Scan(&t.Account, &t.AssetName, &t.Username); err != nil {
				return err
			}
			byID[t.Account] = t
		}
		return rows.Err()
	})
	if err != nil {
		return AdhocRun{}, err
	}
	if len(byID) != len(accounts) {
		return AdhocRun{}, ErrTargetNotFound
	}
	for _, id := range accounts {
		t := byID[id]
		d, err := s.access.Decide(ctx, org, access.Request{User: user.ID, Account: id, Protocol: "ssh", SourceIP: client, At: run.CreatedAt})
		if errors.Is(err, iam.ErrNotFound) {
			return AdhocRun{}, ErrTargetNotFound
		} else if err != nil {
			return AdhocRun{}, err
		}
		switch {
		case !d.Allowed:
			t.Refused = AdhocAccessDenied
		case !slices.Contains(d.Actions, access.ActionConnect):
			t.Refused = AdhocActionNotAllowed
		}
		run.Targets = append(run.Targets, t)
	}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		for i := range run.Targets {
			t := &run.Targets[i]
			if t.Refused != "" {
				continue
			}
			ps, err := commandpolicy.ApplicableTx(ctx, tx, org, commandpolicy.Scope{User: user.ID, Account: t.Account, Protocol: "ssh"})
			if err != nil {
				return err
			}
			set, err := cmdpolicy.Compile(commandpolicy.Rules(ps))
			if err != nil {
				return err
			}
			if v := set.Check(command, cmdpolicy.Shell); cmdpolicy.Refuses(v.Action()) {
				t.Refused, t.PolicyName = AdhocCommandPolicy, v.Rule.Name
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO adhoc_runs (id, org_id, user_id, session_id, command, command_shown, redacted, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			run.ID, org, user.ID, session, command, run.Command, run.Redacted, run.CreatedAt); err != nil {
			return err
		}
		for i, t := range run.Targets {
			if _, err := tx.Exec(ctx, `INSERT INTO adhoc_run_targets (org_id, run_id, position, account_id, asset_name, username, refused, policy_name)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				org, run.ID, i, t.Account, t.AssetName, t.Username, nullText(t.Refused), nullText(t.PolicyName)); err != nil {
				return err
			}
		}
		run.Total = len(run.Targets)
		for _, t := range run.Targets {
			if t.Refused != "" {
				run.RefusedCount++
			}
		}
		actor := audit.UserActor(user.ID, user.Username)
		return audit.Append(ctx, tx, audit.Event{Schema: AdhocRunCreated, Org: org, Actor: &actor, SessionID: session.String(),
			Target:  map[string]string{"adhoc_run_id": run.ID.String()},
			Outcome: audit.Success,
			Data: map[string]any{"command": run.Command, "redacted": run.Redacted, "targets": run.Total, "refused": run.RefusedCount,
				"source_ip": addr(client)}})
	})
	if err != nil {
		return AdhocRun{}, err
	}
	return run, nil
}

// AdhocTickets gives user, in the session that created run, a ticket of
// mode ModeExec for each of accounts that may still be opened (not
// refused, no ticket of theirs redeemed yet). Others are left out.
func (s *Service) AdhocTickets(ctx context.Context, user iam.User, session, org, run uuid.UUID, accounts []uuid.UUID,
	client netip.Addr) ([]Ticket, error) {
	if len(accounts) == 0 || len(accounts) > MaxAdhocTickets || !distinctIDs(accounts) {
		return nil, fmt.Errorf("%w: 1 to %d distinct accounts", iam.ErrInvalid, MaxAdhocTickets)
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return nil, err
	}
	now := s.now()
	var out []Ticket
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var mine bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM adhoc_runs WHERE org_id = $1 AND id = $2 AND user_id = $3 AND session_id = $4)`,
			org, run, user.ID, session).Scan(&mine); err != nil {
			return err
		}
		if !mine {
			return ErrTargetNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM terminal_tickets WHERE org_id = $1 AND expires_at < $2", org, now.Add(-time.Hour)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT account_id, asset_name, username FROM adhoc_run_targets
			WHERE org_id = $1 AND run_id = $2 AND account_id = ANY($3) AND refused IS NULL AND claimed_at IS NULL
			ORDER BY position`, org, run, accounts)
		if err != nil {
			return err
		}
		targets, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Ticket, error) {
			var t Ticket
			err := r.Scan(&t.Account, &t.AssetName, &t.Username)
			return t, err
		})
		if err != nil {
			return err
		}
		for _, t := range targets {
			secret, digest, err := ticketSecret()
			if err != nil {
				return err
			}
			t.Mode, t.ExpiresAt = ModeExec, now.Add(TicketTTL)
			if _, err := tx.Exec(ctx, `INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, client_address,
					mode, adhoc_run_id, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				digest, org, session, user.ID, t.Account, addr(client), ModeExec, run, now, t.ExpiresAt); err != nil {
				return err
			}
			t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// ticketSecret returns a ticket's random part and its digest.
func ticketSecret() ([]byte, []byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(secret)
	return secret, digest[:], nil
}

// AdhocOpened records the connection opened for a target of run, or, when
// the decision refused it at redemption, why (refused "" with a
// connection).
func (s *Service) AdhocOpened(ctx context.Context, org, run, account uuid.UUID, connection uuid.UUID, refused string) error {
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if refused != "" {
			_, err := tx.Exec(ctx, `UPDATE adhoc_run_targets SET refused = $4
				WHERE org_id = $1 AND run_id = $2 AND account_id = $3 AND connection_id IS NULL AND refused IS NULL`, org, run, account, refused)
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE adhoc_run_targets SET connection_id = $4
			WHERE org_id = $1 AND run_id = $2 AND account_id = $3 AND connection_id IS NULL AND refused IS NULL`, org, run, account, connection)
		return err
	})
}

// adhocColumns are a run's columns, with its counts of targets.
const adhocColumns = `r.id, r.org_id, r.user_id, coalesce(u.username, ''), r.command_shown, r.redacted, r.created_at,
	(SELECT count(*) FROM adhoc_run_targets t WHERE t.org_id = r.org_id AND t.run_id = r.id),
	(SELECT count(*) FROM adhoc_run_targets t WHERE t.org_id = r.org_id AND t.run_id = r.id AND t.refused IS NOT NULL),
	(SELECT count(*) FROM adhoc_run_targets t WHERE t.org_id = r.org_id AND t.run_id = r.id AND t.connection_id IS NOT NULL)`

func scanAdhocRun(row pgx.CollectableRow) (AdhocRun, error) {
	var r AdhocRun
	err := row.Scan(&r.ID, &r.Org, &r.User, &r.Username, &r.Command, &r.Redacted, &r.CreatedAt, &r.Total, &r.RefusedCount, &r.Opened)
	return r, err
}

// ListAdhocRuns lists the runs of org, newest first: only those of the
// users within when it is not nil.
func (s *Service) ListAdhocRuns(ctx context.Context, org uuid.UUID, within []uuid.UUID, page iam.Page) ([]AdhocRun, string, error) {
	limit := page.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []AdhocRun
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var after *uuid.UUID
		if page.After != uuid.Nil {
			after = &page.After
		}
		rows, err := tx.Query(ctx, "SELECT "+adhocColumns+` FROM adhoc_runs r LEFT JOIN users u ON u.id = r.user_id
			WHERE r.org_id = $1 AND ($2::uuid[] IS NULL OR r.user_id = ANY($2))
			AND ($4::uuid IS NULL OR (r.created_at, r.id) < (SELECT c.created_at, c.id FROM adhoc_runs c WHERE c.org_id = $1 AND c.id = $4))
			ORDER BY r.created_at DESC, r.id DESC LIMIT $3`, org, within, limit+1, after)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanAdhocRun)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[limit-1].ID)
	}
	return out, next, nil
}

// GetAdhocRun returns a run of org with its targets and their connections'
// state: only one of the users within when it is not nil.
func (s *Service) GetAdhocRun(ctx context.Context, org, id uuid.UUID, within []uuid.UUID) (AdhocRun, error) {
	var r AdhocRun
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+adhocColumns+` FROM adhoc_runs r LEFT JOIN users u ON u.id = r.user_id
			WHERE r.org_id = $1 AND r.id = $2 AND ($3::uuid[] IS NULL OR r.user_id = ANY($3))`, org, id, within)
		if err != nil {
			return err
		}
		if r, err = pgx.CollectExactlyOneRow(rows, scanAdhocRun); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT t.account_id, t.asset_name, t.username, coalesce(t.refused, ''), coalesce(t.policy_name, ''),
				t.connection_id, coalesce(c.status, ''), coalesce(c.reason, ''),
				(SELECT m.exit_status FROM commands m WHERE m.org_id = t.org_id AND m.connection_id = t.connection_id
					AND m.source = 'exec' ORDER BY m.started_at LIMIT 1)
			FROM adhoc_run_targets t LEFT JOIN connections c ON c.org_id = t.org_id AND c.id = t.connection_id
			WHERE t.org_id = $1 AND t.run_id = $2 ORDER BY t.position`, org, id)
		if err != nil {
			return err
		}
		r.Targets, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (AdhocTarget, error) {
			var t AdhocTarget
			err := row.Scan(&t.Account, &t.AssetName, &t.Username, &t.Refused, &t.PolicyName, &t.Connection, &t.Status, &t.Reason, &t.ExitStatus)
			return t, err
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AdhocRun{}, iam.ErrNotFound
	}
	return r, err
}

func distinctIDs(ids []uuid.UUID) bool {
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func nullText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
