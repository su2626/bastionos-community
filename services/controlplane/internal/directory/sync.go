// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Triggers of a run.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
)

// Options of a run.
type Options struct {
	// DryRun computes and records what would change, and changes nothing.
	DryRun bool
	// Force lifts the mass-disable guard.
	Force   bool
	Trigger string
}

// Run is the record of one run.
type Run struct {
	ID          uuid.UUID
	DirectoryID uuid.UUID
	DryRun      bool
	Trigger     string
	Status      string // "ok" or "failed"
	StartedAt   time.Time
	FinishedAt  time.Time
	Counts      Counts
	Conflicts   []Conflict
	// Error is a stable code and a short message, empty when Status is ok.
	Error string
}

// Run statuses.
const (
	RunOK     = "ok"
	RunFailed = "failed"
)

// maxConflicts bounds what a run record keeps; Counts.Conflicts has the
// total.
const maxConflicts = 200

// runTimeout bounds the reading of the directory.
const runTimeout = 5 * time.Minute

// recordTimeout bounds the database work of a run: loading, applying and
// recording, which happens even when the reading timed out.
const recordTimeout = 2 * time.Minute

// failure returns the message recorded for err: the FailureError's, or a
// generic one that quotes nothing.
func failure(err error) string {
	var fe *FailureError
	switch {
	case errors.As(err, &fe):
		return cut(fe.Error(), 500)
	case errors.Is(err, ErrNoBindSecret):
		return "NO_BIND_SECRET: set the bind password first"
	case errors.Is(err, ErrVaultUnavailable):
		return "SECRETS_UNAVAILABLE: OpenBao did not answer"
	case errors.Is(err, context.DeadlineExceeded):
		return "TIMEOUT: the run took too long"
	}
	return "INTERNAL: the run failed (see the control plane log)"
}

// Describe splits the recorded message of a failure into its code and
// text, for an API answer.
func Describe(err error) (code, message string) {
	code, message, _ = strings.Cut(failure(err), ": ")
	return code, message
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Test connects and binds, then reads the scope: it returns how many users
// and groups the configuration finds, and changes nothing.
func (s *Store) Test(ctx context.Context, org, id uuid.UUID) (Counts, error) {
	d, err := s.Get(ctx, org, id)
	if err != nil {
		return Counts{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	snap, err := s.fetch(ctx, d)
	if err != nil {
		return Counts{}, err
	}
	return Counts{UsersSeen: len(snap.Users), GroupsSeen: len(snap.Groups)}, nil
}

func (s *Store) fetch(ctx context.Context, d Directory) (Snapshot, error) {
	pw, err := s.bindPassword(ctx, d)
	if err != nil {
		return Snapshot{}, err
	}
	src, err := s.Dial(ctx, s.located(d), pw)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = src.Close() }()
	return src.Fetch(ctx)
}

// Sync runs the directory: it reads it, plans, and applies the plan unless
// opt.DryRun. A run that fails is recorded too. The returned error is set
// only when nothing could be recorded (unknown directory, disabled, busy,
// database failure); a directory failure is a recorded run with status
// failed.
func (s *Store) Sync(ctx context.Context, org, id uuid.UUID, opt Options) (Run, error) {
	if opt.Trigger == "" {
		opt.Trigger = TriggerManual
	}
	d, err := s.Get(ctx, org, id)
	if err != nil {
		return Run{}, err
	}
	if d.Status != iam.StatusActive && !opt.DryRun {
		return Run{}, ErrDisabled
	}
	// The database work has its own bounds: a fetch that used up the run's
	// time is still recorded.
	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer dbCancel()
	// Runs applied so far: a run that another one overtakes between its
	// fetch and its apply would apply an older snapshot over a newer one.
	applied, err := s.appliedRuns(dbCtx, org, id)
	if err != nil {
		return Run{}, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	run := Run{ID: newID(), DirectoryID: id, DryRun: opt.DryRun, Trigger: opt.Trigger, StartedAt: now()}
	snap, fetchErr := s.fetch(fetchCtx, d)
	ctx = dbCtx
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('bastionos:directory:' || $1::text))", id).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrBusy
		}
		// Deleted while the directory was read: nothing is recorded.
		if _, err := get(ctx, tx, org, id, false); err != nil {
			return err
		}
		if fetchErr != nil {
			run.Status, run.Error = RunFailed, failure(fetchErr)
			if !errors.As(fetchErr, new(*FailureError)) {
				s.log(ctx, "directory run failed", "directory", id.String(), "error", fetchErr)
			}
			return s.record(ctx, tx, org, d, &run)
		}
		if !opt.DryRun {
			n, err := countApplied(ctx, tx, org, id)
			if err != nil {
				return err
			}
			if n != applied {
				return ErrBusy
			}
		}
		st, err := loadState(ctx, tx, org, id, snap)
		if err != nil {
			return err
		}
		plan := MakePlan(snap, st, d.CreateGroups, opt.Force)
		run.Counts = plan.Counts(snap)
		if plan.Guard != "" {
			run.Status = RunFailed
			switch plan.Guard {
			case "EMPTY_RESULT":
				run.Error = "EMPTY_RESULT: the directory returned no user while some are linked; nothing was changed (run again with force if this is expected)"
			default:
				run.Error = "MASS_DISABLE: the run would disable more than half of the linked users; nothing was changed (check the scope, or run again with force)"
			}
			run.Conflicts = capConflicts(plan.Conflicts)
			return s.record(ctx, tx, org, d, &run)
		}
		if !opt.DryRun {
			if err := apply(ctx, tx, org, id, &plan); err != nil {
				return err
			}
			if snap.DNSDomain != "" {
				if _, err := tx.Exec(ctx, "UPDATE directories SET dns_domain = $3, netbios_name = $4 WHERE org_id = $1 AND id = $2",
					org, id, snap.DNSDomain, snap.NetBIOS); err != nil {
					return err
				}
			}
			run.Counts = plan.Counts(snap)
		}
		run.Status = RunOK
		run.Conflicts = capConflicts(plan.Conflicts)
		return s.record(ctx, tx, org, d, &run)
	})
	if err != nil {
		return Run{}, err
	}
	return run, nil
}

func capConflicts(c []Conflict) []Conflict {
	if c == nil {
		return []Conflict{}
	}
	if len(c) > maxConflicts {
		return c[:maxConflicts]
	}
	return c
}

// record stores the run and, for a real one, the directory's last run.
func (s *Store) record(ctx context.Context, tx pgx.Tx, org uuid.UUID, d Directory, run *Run) error {
	run.FinishedAt = now()
	if run.Conflicts == nil {
		run.Conflicts = []Conflict{}
	}
	counts, err := json.Marshal(run.Counts)
	if err != nil {
		return err
	}
	conflicts, err := json.Marshal(run.Conflicts)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO directory_syncs (id, org_id, directory_id, dry_run, trigger, status, started_at,
			finished_at, counts, conflicts, error) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		run.ID, org, d.ID, run.DryRun, run.Trigger, run.Status, run.StartedAt, run.FinishedAt, counts, conflicts, run.Error); err != nil {
		return err
	}
	if run.DryRun {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE directories SET last_run_at = $3,
			last_success_at = CASE WHEN $4 THEN $3 ELSE last_success_at END, last_error = $5
		WHERE org_id = $1 AND id = $2`, org, d.ID, run.FinishedAt, run.Status == RunOK, run.Error); err != nil {
		return err
	}
	return changed(ctx, tx, org, "directory", "sync", d.ID, map[string]any{
		"run_id": run.ID.String(), "trigger": run.Trigger, "status": run.Status, "counts": run.Counts})
}

// appliedRuns counts the runs of the directory that changed something.
// Rows of directory_syncs are never deleted, so the count only grows.
func (s *Store) appliedRuns(ctx context.Context, org, id uuid.UUID) (int, error) {
	var n int
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		n, err = countApplied(ctx, tx, org, id)
		return err
	})
	return n, err
}

func countApplied(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM directory_syncs
		WHERE org_id = $1 AND directory_id = $2 AND NOT dry_run AND status = 'ok'`, org, id).Scan(&n)
	return n, err
}

// lockSystemAdmins takes, until tx ends, the lock that every change able to
// remove the last installation administrator takes (iam.LockSystemAdmins,
// authz.Unbind), and returns the active users bound directly to org_admin
// in the system organization. tx is scoped to org; the system scope is
// taken for the reads and given back.
func lockSystemAdmins(ctx context.Context, tx pgx.Tx, org uuid.UUID) (map[uuid.UUID]bool, error) {
	if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", store.SystemOrgID.String()); err != nil {
		return nil, err
	}
	if _, err := iam.LockSystemAdmins(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT b.user_id FROM role_bindings b JOIN users u ON u.id = b.user_id AND u.status = 'active'
		WHERE b.org_id = $1 AND b.role = 'org_admin'`, store.SystemOrgID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", org.String()); err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// loadState reads what BastionOS holds for the directory, and which of the
// usernames the snapshot would create are taken.
func loadState(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, snap Snapshot) (State, error) {
	st := State{Users: map[string]LinkedUser{}, Groups: map[string]LinkedGroup{}, Memberships: map[Pair]bool{},
		TakenUsernames: map[string]bool{}, GroupNames: map[string]uuid.UUID{}}
	rows, err := tx.Query(ctx, `SELECT l.external_id, u.id, u.username, u.display_name, coalesce(u.email, ''), u.status,
			coalesce(l.disabled_by_sync AND l.sync_disabled_at = u.disabled_at, false), l.dn
		FROM directory_users l JOIN users u ON u.id = l.user_id
		WHERE l.org_id = $1 AND l.directory_id = $2`, org, id)
	if err != nil {
		return st, err
	}
	var lu LinkedUser
	if _, err := pgx.ForEachRow(rows, []any{&lu.ExternalID, &lu.UserID, &lu.Username, &lu.DisplayName, &lu.Email,
		&lu.Status, &lu.DisabledBySync, &lu.DN}, func() error {
		st.Users[lu.ExternalID] = lu
		return nil
	}); err != nil {
		return st, err
	}
	if err := loadReleased(ctx, tx, org, id, snap, &st); err != nil {
		return st, err
	}
	rows, err = tx.Query(ctx, `SELECT id, external_id, dn, name, group_id, present FROM directory_groups
		WHERE org_id = $1 AND directory_id = $2`, org, id)
	if err != nil {
		return st, err
	}
	var lg LinkedGroup
	if _, err := pgx.ForEachRow(rows, []any{&lg.ID, &lg.ExternalID, &lg.DN, &lg.Name, &lg.GroupID, &lg.Present}, func() error {
		g := lg
		if lg.GroupID != nil {
			gid := *lg.GroupID
			g.GroupID = &gid
		}
		st.Groups[lg.ExternalID] = g
		return nil
	}); err != nil {
		return st, err
	}
	rows, err = tx.Query(ctx, `SELECT m.group_id, m.user_id FROM group_members m
		JOIN directory_users l ON l.org_id = m.org_id AND l.user_id = m.user_id AND l.directory_id = $2
		WHERE m.org_id = $1 AND m.source = 'directory'`, org, id)
	if err != nil {
		return st, err
	}
	var pair Pair
	if _, err := pgx.ForEachRow(rows, []any{&pair.Group, &pair.User}, func() error {
		st.Memberships[pair] = true
		return nil
	}); err != nil {
		return st, err
	}
	rows, err = tx.Query(ctx, "SELECT lower(name), id FROM groups WHERE org_id = $1", org)
	if err != nil {
		return st, err
	}
	var name string
	var gid uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&name, &gid}, func() error {
		st.GroupNames[name] = gid
		return nil
	}); err != nil {
		return st, err
	}
	var candidates []string
	for _, e := range snap.Users {
		// Read for those to create and those to rename.
		if u := Username(e.Username); u != "" && u != st.Users[e.ExternalID].Username {
			candidates = append(candidates, u)
		}
	}
	if len(candidates) > 0 {
		rows, err = tx.Query(ctx, "SELECT username FROM users WHERE username = ANY($1)", candidates)
		if err != nil {
			return st, err
		}
		taken, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return st, err
		}
		for _, u := range taken {
			st.TakenUsernames[u] = true
		}
	}
	return st, nil
}

// apply carries out plan in tx. Users it could not disable (the last
// installation administrator) become conflicts.
func apply(ctx context.Context, tx pgx.Tx, org, dir uuid.UUID, plan *Plan) error {
	// Read under the installation-wide lock, in this transaction: two runs,
	// or a run and an administrator, cannot each take one of the last two.
	// Taken before any write, as iam takes it, so the two never wait on
	// each other's rows.
	var admins map[uuid.UUID]bool
	if len(plan.Disable) > 0 {
		var err error
		if admins, err = lockSystemAdmins(ctx, tx, org); err != nil {
			return err
		}
	}
	t := now()
	userIDs := map[string]uuid.UUID{}
	for _, u := range plan.Update {
		userIDs[u.ExternalID] = u.UserID
	}
	for _, c := range plan.Create {
		u, err := iam.CreateMemberTx(ctx, tx, org, iam.UserCreate{Username: c.Username, DisplayName: c.DisplayName, Email: c.Email})
		if errors.Is(err, iam.ErrConflict) {
			// Taken since the state was read.
			plan.Conflicts = append(plan.Conflicts, Conflict{Code: ConflictUsernameTaken, Subject: c.DN})
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO directory_users (org_id, directory_id, external_id, user_id, dn, seen_at, principal_name)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''))`, org, dir, c.ExternalID, u.ID, c.DN, t, c.Principal); err != nil {
			return err
		}
		userIDs[c.ExternalID] = u.ID
	}
	for _, u := range plan.Update {
		if u.Adopt {
			// Released by a deleted directory (ADR-0115): linked again.
			tag, err := tx.Exec(ctx, `INSERT INTO directory_users (org_id, directory_id, external_id, user_id, dn, seen_at, disabled_by_sync, sync_disabled_at, principal_name)
				SELECT $1, $2, $3, $4, $5, $6, $7, CASE WHEN $7 THEN (SELECT disabled_at FROM users WHERE id = $4) END, NULLIF($8, '')
				WHERE NOT EXISTS (SELECT 1 FROM directory_users WHERE user_id = $4 AND released_at IS NULL)`,
				org, dir, u.ExternalID, u.UserID, u.DN, t, u.DisabledBySync, u.Principal)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrBusy // linked by another directory since the state was read
			}
		} else if _, err := tx.Exec(ctx, `UPDATE directory_users SET dn = $4, seen_at = $5, principal_name = NULLIF($6, '')
			WHERE org_id = $1 AND directory_id = $2 AND external_id = $3`, org, dir, u.ExternalID, u.DN, t, u.Principal); err != nil {
			return err
		}
		if u.DisplayName == nil && u.Email == nil && u.Username == nil {
			continue
		}
		var email *string
		if u.Email != nil && *u.Email != "" {
			email = u.Email
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET display_name = COALESCE($2, display_name),
				email = CASE WHEN $3 THEN $4 ELSE email END, updated_at = $5 WHERE id = $1`,
			u.UserID, u.DisplayName, u.Email != nil, email, t); err != nil {
			return err
		}
		fields := []string{}
		if u.Username != nil {
			var renamed bool
			if err := tx.QueryRow(ctx, "SELECT bastionos_rename_directory_user($1, $2, $3)", dir, u.UserID, *u.Username).Scan(&renamed); err != nil {
				return err
			}
			if !renamed { // taken since the state was read
				plan.Conflicts = append(plan.Conflicts, Conflict{Code: ConflictUsernameChanged, Subject: u.DN})
			} else {
				fields = append(fields, "username")
			}
		}
		if u.DisplayName != nil {
			fields = append(fields, "display_name")
		}
		if u.Email != nil {
			fields = append(fields, "email")
		}
		if err := changed(ctx, tx, store.SystemOrgID, "user", "update", u.UserID, map[string]any{"fields": fields, "source": "directory"}); err != nil {
			return err
		}
	}
	// Status changes. Disabling revokes the user's sessions, like an
	// administrator's.
	remaining := len(admins)
	var disabled []uuid.UUID
	for _, id := range plan.Disable {
		if admins[id] {
			if remaining <= 1 {
				plan.Conflicts = append(plan.Conflicts, Conflict{Code: ConflictLastAdmin, Subject: id.String()})
				continue
			}
			remaining--
		}
		if err := setStatus(ctx, tx, id, iam.StatusDisabled, t); err != nil {
			return err
		}
		disabled = append(disabled, id)
	}
	plan.Disable = disabled
	for _, id := range plan.Enable {
		if err := setStatus(ctx, tx, id, iam.StatusActive, t); err != nil {
			return err
		}
	}

	// Groups.
	groupIDs := map[string]uuid.UUID{}
	for i := range plan.Groups {
		g := &plan.Groups[i]
		if g.CreateName != "" {
			created, err := iam.CreateGroupTx(ctx, tx, org, iam.GroupCreate{Name: g.CreateName, Description: "From directory: " + cut(g.Name, 900)})
			if errors.Is(err, iam.ErrConflict) || errors.Is(err, iam.ErrInvalid) {
				plan.Conflicts = append(plan.Conflicts, Conflict{Code: ConflictGroupNameTaken, Subject: g.DN})
				g.CreateName = ""
			} else if err != nil {
				return err
			} else {
				g.GroupID = &created.ID
			}
		}
		if g.GroupID != nil {
			groupIDs[g.ExternalID] = *g.GroupID
		}
		if g.New {
			if _, err := tx.Exec(ctx, `INSERT INTO directory_groups (id, org_id, directory_id, external_id, dn, name, group_id, seen_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, newID(), org, dir, g.ExternalID, g.DN, cut(g.Name, 256), g.GroupID, t); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE directory_groups SET dn = $4, name = $5, present = true, seen_at = $6,
				group_id = COALESCE(group_id, $7)
			WHERE org_id = $1 AND directory_id = $2 AND external_id = $3`, org, dir, g.ExternalID, g.DN, cut(g.Name, 256), t, g.GroupID); err != nil {
			return err
		}
	}
	if len(plan.GoneGroups) > 0 {
		if _, err := tx.Exec(ctx, "UPDATE directory_groups SET present = false WHERE org_id = $1 AND id = ANY($2)", org, plan.GoneGroups); err != nil {
			return err
		}
	}

	// Memberships, recorded per group in the audit trail.
	added := map[uuid.UUID][]string{}
	var adds []AddMember
	for _, m := range plan.AddMembers {
		gid, ok1 := groupIDs[m.GroupExt]
		uid, ok2 := userIDs[m.UserExt]
		if !ok1 || !ok2 {
			continue // the group or the user could not be created
		}
		tag, err := tx.Exec(ctx, `INSERT INTO group_members (org_id, group_id, user_id, source) VALUES ($1, $2, $3, 'directory')
			ON CONFLICT DO NOTHING`, org, gid, uid)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			added[gid] = append(added[gid], uid.String())
			adds = append(adds, m)
		}
	}
	plan.AddMembers = adds
	removed := map[uuid.UUID][]string{}
	for _, m := range plan.RemoveMembers {
		if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE org_id = $1 AND group_id = $2 AND user_id = $3 AND source = 'directory'`,
			org, m.Group, m.User); err != nil {
			return err
		}
		removed[m.Group] = append(removed[m.Group], m.User.String())
	}
	groups := map[uuid.UUID]bool{}
	for g := range added {
		groups[g] = true
	}
	for g := range removed {
		groups[g] = true
	}
	for g := range groups {
		extra := map[string]any{"source": iam.MembershipDirectory, "directory_id": dir.String()}
		if a := added[g]; len(a) > 0 {
			extra["added"] = capList(a)
			extra["added_count"] = len(a)
		}
		if r := removed[g]; len(r) > 0 {
			extra["removed"] = capList(r)
			extra["removed_count"] = len(r)
		}
		if err := changed(ctx, tx, org, "group_member", "sync", g, extra); err != nil {
			return err
		}
	}
	return nil
}

// capList bounds the user IDs one audit event carries; the count has the
// total.
func capList(s []string) []string {
	if len(s) > 500 {
		return s[:500]
	}
	return s
}

// setStatus disables or enables a linked user, as iam.UpdateUser does, and
// records on the link that the sync did it.
func setStatus(ctx context.Context, tx pgx.Tx, id uuid.UUID, status string, t time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET status = $2,
			disabled_at = CASE WHEN $2 = 'disabled' THEN COALESCE(disabled_at, $3) ELSE NULL END, updated_at = $3
		WHERE id = $1`, id, status, t); err != nil {
		return err
	}
	extra := map[string]any{"status": status, "source": "directory"}
	if status == iam.StatusDisabled {
		tag, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", id, t)
		if err != nil {
			return err
		}
		extra["sessions_revoked"] = tag.RowsAffected()
		// API tokens die with the account, whoever disables it (ADR-0141).
		// SSH keys stay, refused meanwhile (ADR-0161).
		if tag, err = tx.Exec(ctx, "UPDATE api_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", id, t); err != nil {
			return err
		}
		extra["api_tokens_revoked"] = tag.RowsAffected()
		if extra["database_tokens_revoked"], extra["terminal_tickets_revoked"], err = iam.RevokeConnectionTokens(ctx, tx, id, t); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE directory_users SET disabled_by_sync = $2,
			sync_disabled_at = CASE WHEN $2 THEN (SELECT disabled_at FROM users WHERE id = $1) END
		WHERE user_id = $1 AND released_at IS NULL`, id, status == iam.StatusDisabled); err != nil {
		return err
	}
	return changed(ctx, tx, store.SystemOrgID, "user", "set_status", id, extra)
}

// loadReleased adds to st what deleted directories of org released
// (ADR-0115) and the snapshot names by the same immutable identifier,
// read through the same attribute: their users, as linked users to adopt,
// and the BastionOS groups their groups fed, as mappings to restore. A
// user or group another live link holds is left alone.
func loadReleased(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, snap Snapshot, st *State) error {
	var users, groups []string
	for _, e := range snap.Users {
		if _, linked := st.Users[e.ExternalID]; !linked && e.ExternalID != "" {
			users = append(users, e.ExternalID)
		}
	}
	for _, g := range snap.Groups {
		if g.ExternalID != "" {
			groups = append(groups, g.ExternalID)
		}
	}
	if len(users) > 0 {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (l.external_id) l.external_id, u.id, u.username, u.display_name,
				coalesce(u.email, ''), u.status, coalesce(l.disabled_by_sync AND l.sync_disabled_at = u.disabled_at, false), l.dn
			FROM directory_users l
			JOIN directories o ON o.org_id = l.org_id AND o.id = l.directory_id
			JOIN directories d ON d.org_id = l.org_id AND d.id = $2 AND d.id_attribute = o.id_attribute
			JOIN users u ON u.id = l.user_id
			WHERE l.org_id = $1 AND l.released_at IS NOT NULL AND o.deleted_at IS NOT NULL AND l.external_id = ANY($3)
				AND NOT EXISTS (SELECT 1 FROM directory_users x WHERE x.user_id = l.user_id AND x.released_at IS NULL)
			ORDER BY l.external_id, l.released_at DESC`, org, id, users)
		if err != nil {
			return err
		}
		var lu LinkedUser
		if _, err := pgx.ForEachRow(rows, []any{&lu.ExternalID, &lu.UserID, &lu.Username, &lu.DisplayName, &lu.Email,
			&lu.Status, &lu.DisabledBySync, &lu.DN}, func() error {
			u := lu
			u.Adopt = true
			st.Users[u.ExternalID] = u
			return nil
		}); err != nil {
			return err
		}
	}
	if len(groups) > 0 {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (g.external_id) g.external_id, g.released_group_id
			FROM directory_groups g
			JOIN directories o ON o.org_id = g.org_id AND o.id = g.directory_id
			JOIN directories d ON d.org_id = g.org_id AND d.id = $2 AND d.id_attribute = o.id_attribute
			WHERE g.org_id = $1 AND o.deleted_at IS NOT NULL AND g.released_group_id IS NOT NULL AND g.external_id = ANY($3)
				AND NOT EXISTS (SELECT 1 FROM directory_groups x WHERE x.org_id = g.org_id AND x.group_id = g.released_group_id)
			ORDER BY g.external_id, o.deleted_at DESC`, org, id, groups)
		if err != nil {
			return err
		}
		var ext string
		var gid uuid.UUID
		if _, err := pgx.ForEachRow(rows, []any{&ext, &gid}, func() error {
			if st.ReleasedGroups == nil {
				st.ReleasedGroups = map[string]uuid.UUID{}
			}
			st.ReleasedGroups[ext] = gid
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
