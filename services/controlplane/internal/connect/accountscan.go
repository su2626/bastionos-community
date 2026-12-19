// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Account scans a premium module asks for (ADR-0140). Infrastructure
// Discovery asks the core to list the local accounts of a host, as a
// member and through one of the host's accounts: the access decision must
// allow that member to connect to the account now, as for a scheduled
// rotation (ADR-0077), and is made again when a gateway claims the scan.
// An SSH gateway signs in, runs a fixed read-only command and reports the
// accounts the host lists. The module reads them; it never receives the
// credential used.

// ModeScan lists the local accounts of the target; it needs connect.
const ModeScan = "scan"

// Account scan statuses.
const (
	ScanPending   = "pending"
	ScanRunning   = "running"
	ScanSucceeded = "succeeded"
	ScanFailed    = "failed"
)

// Limits of account scans.
const (
	// MaxFoundAccounts is the most accounts a scan records.
	MaxFoundAccounts = 5000
	// ScanPendingFor fails a scan no gateway claimed (no_gateway).
	ScanPendingFor = 10 * time.Minute
	// ScanRunningFor fails a scan no gateway reported (interrupted).
	ScanRunningFor = 5 * time.Minute
	// ScanKeptFor is how long an ended scan is kept: the module has read
	// it long before.
	ScanKeptFor = 30 * 24 * time.Hour
)

// ScanPlatforms are the platforms whose accounts a scan reads: those
// whose local accounts are in /etc/passwd and /etc/group (macOS keeps
// them in its directory service: not scanned).
var ScanPlatforms = []string{"linux", "unix"}

// Errors of account scans.
var (
	// ErrScansUnavailable: no OpenBao, so no credential to sign in with.
	ErrScansUnavailable = errors.New("account scans unavailable")
	// ErrScanOpen: the account has a scan pending or running.
	ErrScanOpen = errors.New("a scan of the account is in progress")
	// ErrNotScannable: the account's asset is not a POSIX host reached
	// by SSH, or the account has no credential to sign in with.
	ErrNotScannable = errors.New("the account cannot scan its host")
)

// FoundAccount is an account a host lists.
type FoundAccount struct {
	Username string   `json:"username"`
	UID      int64    `json:"uid"`
	GID      int64    `json:"gid"`
	Home     string   `json:"home"`
	Shell    string   `json:"shell"`
	Groups   []string `json:"groups"`
	// Login: the shell lets the account sign in (not nologin, false...).
	Login bool `json:"login"`
	// Privileged: UID 0, or a member of sudo, wheel, admin or root.
	Privileged bool `json:"privileged"`
	// System: a UID below 1000 other than 0.
	System bool `json:"system"`
}

var foundName = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._@$-]{0,63}$`)

// CheckFound tells whether a gateway's report of found accounts is
// acceptable: at most MaxFoundAccounts distinct valid names, bounded
// fields without control characters.
func CheckFound(found []FoundAccount) bool {
	if len(found) > MaxFoundAccounts {
		return false
	}
	text := func(s string, n int) bool { return len(s) <= n && !strings.ContainsFunc(s, unicode.IsControl) }
	seen := make(map[string]bool, len(found))
	for _, f := range found {
		if !foundName.MatchString(f.Username) || seen[f.Username] || f.UID < 0 || f.GID < 0 || f.UID > 1<<32 || f.GID > 1<<32 ||
			!text(f.Home, 256) || !text(f.Shell, 256) || len(f.Groups) > 64 {
			return false
		}
		seen[f.Username] = true
		for _, g := range f.Groups {
			if !foundName.MatchString(g) {
				return false
			}
		}
	}
	return true
}

// AccountScan is a scan and, once it succeeded, what it found.
type AccountScan struct {
	ID          uuid.UUID
	Org         uuid.UUID
	Account     uuid.UUID
	Asset       uuid.UUID
	RequestedBy uuid.UUID
	Module      string
	Reference   string
	Status      string
	Reason      string
	Connection  *uuid.UUID
	Found       []FoundAccount
	CreatedAt   time.Time
	StartedAt   *time.Time
	EndedAt     *time.Time
}

const scanColumns = `id, org_id, account_id, asset_id, requested_by, module, reference, status, coalesce(reason, ''), connection_id, found,
	created_at, started_at, ended_at`

func scanAccountScan(row pgx.CollectableRow) (AccountScan, error) {
	var a AccountScan
	var found []byte
	if err := row.Scan(&a.ID, &a.Org, &a.Account, &a.Asset, &a.RequestedBy, &a.Module, &a.Reference, &a.Status, &a.Reason, &a.Connection,
		&found, &a.CreatedAt, &a.StartedAt, &a.EndedAt); err != nil {
		return AccountScan{}, err
	}
	if found != nil {
		if err := json.Unmarshal(found, &a.Found); err != nil {
			return AccountScan{}, err
		}
		if a.Found == nil {
			a.Found = []FoundAccount{}
		}
	}
	return a, nil
}

// BeginAccountScan records a scan of the host of account that module asks
// for as user, with the module's reference. user must be an active member
// whom the access decision allows to connect to the account now (from no
// address); the caller checks accounts:write.
func (s *Service) BeginAccountScan(ctx context.Context, org, account uuid.UUID, user iam.User, module, reference string) (AccountScan, error) {
	if s.Vault == nil {
		return AccountScan{}, ErrScansUnavailable
	}
	if module == "" || reference == "" || len(reference) > 128 || strings.ContainsFunc(reference, unicode.IsControl) {
		return AccountScan{}, iam.ErrInvalid
	}
	if user.Status != iam.StatusActive {
		return AccountScan{}, &DeniedError{Reason: RotationUserInactive}
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return AccountScan{}, err
	}
	var asset uuid.UUID
	var platform, credential string
	var ssh bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.id, a.platform, ac.credential_type,
				EXISTS (SELECT 1 FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = 'ssh')
			FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&asset, &platform, &credential, &ssh)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AccountScan{}, ErrTargetNotFound
	} else if err != nil {
		return AccountScan{}, err
	}
	if !ssh || !slices.Contains(ScanPlatforms, platform) || credential == inventory.CredentialToken {
		return AccountScan{}, ErrNotScannable
	}
	d, err := s.access.Decide(ctx, org, access.Request{User: user.ID, Account: account, Protocol: "ssh", SourceIP: netip.Addr{}, At: s.now()})
	if errors.Is(err, iam.ErrNotFound) {
		return AccountScan{}, ErrTargetNotFound
	} else if err != nil {
		return AccountScan{}, err
	}
	if !d.Allowed {
		return AccountScan{}, &DeniedError{Reason: d.Reason}
	}
	if !modeAllowed(ModeScan, d.Actions) {
		return AccountScan{}, &DeniedError{Reason: "action_not_allowed"}
	}
	id, err := uuid.NewV7()
	if err != nil {
		return AccountScan{}, err
	}
	var out AccountScan
	actor := moduleActor(module)
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `INSERT INTO account_scans (id, org_id, account_id, asset_id, requested_by, module, reference, status,
				created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8) RETURNING `+scanColumns,
			id, org, account, asset, user.ID, module, reference, s.now())
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scanAccountScan); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"account_id": account.String(), "asset_id": asset.String()},
			Data: audit.Change("account", "accounts.scan", account, map[string]any{"scan_id": id.String(), "module": module,
				"reference": reference, "user_id": user.ID.String()})})
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return AccountScan{}, ErrScanOpen
	}
	return out, err
}

// ModuleAccountScan returns a scan module asked for, iam.ErrNotFound for
// any other.
func (s *Service) ModuleAccountScan(ctx context.Context, org, id uuid.UUID, module string) (AccountScan, error) {
	var a AccountScan
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+scanColumns+" FROM account_scans WHERE org_id = $1 AND id = $2 AND module = $3", org, id, module)
		if err != nil {
			return err
		}
		a, err = pgx.CollectExactlyOneRow(rows, scanAccountScan)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AccountScan{}, iam.ErrNotFound
	}
	return a, err
}

// finishScan ends a scan in one of states, recording its outcome and
// what it found; false when it was in none of them.
func (s *Service) finishScan(ctx context.Context, org, id uuid.UUID, states []string, status, reason string, found []FoundAccount,
	actor audit.Actor) (bool, error) {
	var b []byte
	if status == ScanSucceeded {
		if found == nil {
			found = []FoundAccount{}
		}
		var err error
		if b, err = json.Marshal(found); err != nil {
			return false, err
		}
	}
	ended := false
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var account, asset uuid.UUID
		err := tx.QueryRow(ctx, `UPDATE account_scans SET status = $4, reason = nullif($5, ''), found = $6, ended_at = $7,
				started_at = coalesce(started_at, $7)
			WHERE org_id = $1 AND id = $2 AND status = ANY($3) RETURNING account_id, asset_id`,
			org, id, states, status, reason, b, s.now()).Scan(&account, &asset)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		ended = true
		outcome := audit.Success
		if status != ScanSucceeded {
			outcome = audit.Failure
		}
		data := audit.Change("account", "accounts.scan.end", account, map[string]any{"scan_id": id.String(), "result": status,
			"reason": reason})
		if status == ScanSucceeded {
			data["found"] = len(found)
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Actor: &actor, Outcome: outcome,
			Target: map[string]string{"account_id": account.String(), "asset_id": asset.String()}, Data: data})
	})
	return ended, err
}

// ClaimedAccountScan is a scan a gateway claimed, with the connection
// decided for it.
type ClaimedAccountScan struct {
	Grant Grant
	Scan  AccountScan
}

// ClaimAccountScan hands the oldest scan waiting for a gateway to the
// gateway of r, decided for the user the scan runs as. It reports false
// when none waits. A scan that cannot run (the user left or lost
// accounts:write, the decision refuses it) fails, audited, and the next
// one is tried.
func (s *Service) ClaimAccountScan(ctx context.Context, r Request) (ClaimedAccountScan, bool, error) {
	if s.Vault == nil {
		return ClaimedAccountScan{}, false, nil
	}
	var queued []struct{ org, id uuid.UUID }
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT org_id, id FROM bastionos_queued_account_scans($1)", 10)
		if err != nil {
			return err
		}
		queued, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{ org, id uuid.UUID }, error) {
			var q struct{ org, id uuid.UUID }
			return q, row.Scan(&q.org, &q.id)
		})
		return err
	})
	if err != nil {
		return ClaimedAccountScan{}, false, err
	}
	gateway := audit.Actor{Type: audit.ActorSystem, Display: r.Gateway}
	for _, q := range queued {
		var sc AccountScan
		claimed := false
		err := s.db.InOrg(ctx, q.org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `UPDATE account_scans SET status = 'running', started_at = $3
				WHERE org_id = $1 AND id = $2 AND status = 'pending' RETURNING `+scanColumns, q.org, q.id, s.now())
			if err != nil {
				return err
			}
			sc, err = pgx.CollectExactlyOneRow(rows, scanAccountScan)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			claimed = err == nil
			return err
		})
		if err != nil {
			return ClaimedAccountScan{}, false, err
		}
		if !claimed {
			continue // another gateway took it
		}
		fail := func(reason string) error {
			_, err := s.finishScan(ctx, sc.Org, sc.ID, []string{ScanRunning}, ScanFailed, reason, nil, gateway)
			return err
		}
		user, err := s.iam.GetUser(ctx, sc.RequestedBy)
		if errors.Is(err, iam.ErrNotFound) || (err == nil && user.Status != iam.StatusActive) {
			if err := fail(RotationUserInactive); err != nil {
				return ClaimedAccountScan{}, false, err
			}
			continue
		} else if err != nil {
			return ClaimedAccountScan{}, false, err
		}
		allowed := false
		if s.Permissions != nil {
			perms, err := s.Permissions.Permissions(ctx, sc.Org, user)
			if err != nil {
				return ClaimedAccountScan{}, false, err
			}
			allowed = perms.Has(authz.AccountsWrite)
		}
		if !allowed {
			if err := fail(RotationNotAllowed); err != nil {
				return ClaimedAccountScan{}, false, err
			}
			continue
		}
		req := r
		req.User, req.Session, req.Org, req.Account, req.Target = user, uuid.Nil, sc.Org, sc.Account, Target{}
		req.Protocol, req.Client, req.Relay, req.NeedsConnect, req.Telnet = "ssh", netip.Addr{}, nil, true, false
		g, err := s.Authorize(ctx, req)
		if err != nil {
			reason := RotationRefused
			var denied *DeniedError
			if errors.As(err, &denied) {
				reason = RotationAccessDenied
			}
			if ferr := fail(reason); ferr != nil {
				return ClaimedAccountScan{}, false, ferr
			}
			continue
		}
		if err := s.db.InOrg(ctx, sc.Org, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE account_scans SET connection_id = $3 WHERE org_id = $1 AND id = $2", sc.Org, sc.ID, g.ID)
			return err
		}); err != nil {
			_ = fail(RotationUnavailable)
			_ = s.End(context.WithoutCancel(ctx), sc.Org, g.ID, r.Gateway, true, RotationUnavailable)
			return ClaimedAccountScan{}, false, err
		}
		sc.Connection = &g.ID
		return ClaimedAccountScan{Grant: g, Scan: sc}, true, nil
	}
	return ClaimedAccountScan{}, false, nil
}

// AccountScanResult records what the scan of a connection found, as its
// gateway reports it: succeeded with the accounts, or failed with a
// reason.
func (s *Service) AccountScanResult(ctx context.Context, org, connection uuid.UUID, gateway, outcome, reason string,
	found []FoundAccount) error {
	if (outcome != ScanSucceeded && outcome != ScanFailed) || (reason != "" && !reasonOK(reason)) ||
		(outcome == ScanSucceeded && !CheckFound(found)) {
		return ErrState
	}
	var id uuid.UUID
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := lockConn(ctx, tx, org, connection, gateway); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT id FROM account_scans WHERE org_id = $1 AND connection_id = $2", org, connection).Scan(&id)
	}); errors.Is(err, pgx.ErrNoRows) {
		return ErrState
	} else if err != nil {
		return err
	}
	ended, err := s.finishScan(ctx, org, id, []string{ScanRunning}, outcome, reason, found,
		audit.Actor{Type: audit.ActorSystem, Display: gateway})
	if err != nil {
		return err
	}
	if !ended {
		return ErrState
	}
	return nil
}

// SweepAccountScans fails the scans no gateway claimed (no_gateway) or
// reported (interrupted), and deletes those ended long ago.
func (s *Service) SweepAccountScans(ctx context.Context) (int, error) {
	now := s.now()
	type stale struct {
		org, id uuid.UUID
		status  string
	}
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	var list []stale
	for _, org := range orgs {
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "DELETE FROM account_scans WHERE org_id = $1 AND ended_at < $2", org, now.Add(-ScanKeptFor)); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT org_id, id, status FROM account_scans
				WHERE org_id = $1 AND ((status = 'pending' AND created_at < $2) OR (status = 'running' AND started_at < $3)) LIMIT 100`,
				org, now.Add(-ScanPendingFor), now.Add(-ScanRunningFor))
			if err != nil {
				return err
			}
			more, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (stale, error) {
				var st stale
				return st, row.Scan(&st.org, &st.id, &st.status)
			})
			list = append(list, more...)
			return err
		})
		if err != nil {
			return 0, err
		}
	}
	n := 0
	for _, st := range list {
		reason := "no_gateway"
		if st.status == ScanRunning {
			reason = "interrupted"
		}
		ended, err := s.finishScan(ctx, st.org, st.id, []string{st.status}, ScanFailed, reason, nil, audit.Actor{Type: audit.ActorSystem,
			Display: "controlplane"})
		if err != nil {
			return n, err
		}
		if ended {
			n++
		}
	}
	return n, nil
}
