// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package tasks records the runs of the background tasks of the control
// plane and of its retention jobs (ADR-0128), for the console's
// Background tasks page: each pass of a task's loop reports when it
// started, what it handled and whether it failed. Recording never stops a
// task: a failure to record is logged and dropped.
package tasks

import (
	"context"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Names of the tasks.
const (
	AuditCheckpoints    = "audit_checkpoints"
	DirectorySync       = "directory_sync"
	LostConnections     = "lost_connections"
	UnreportedRotations = "unreported_rotations"
	AccountScans        = "account_scan_sweep"
	CommandReviews      = "command_review_expiry"
	SignInReviews       = "sign_in_review_expiry"
	ConnectionReviews   = "connection_review_expiry"
	RecordingText       = "recording_text_index"
	ModuleGrants        = "module_grant_purge"
	AccessEndNotice     = "access_end_notice"
	UpdateCheck         = "update_check"
	UsageReport         = "usage_report"
	AuditRetention      = "audit_retention"
	RecordingRetention  = "recording_retention"
	HistoryErasure      = "asset_history_erasure"
)

// Def is a task the console lists, whether or not it ran.
type Def struct {
	Name string
	// Every is how often it runs when it runs on its own; the update check
	// and the retention jobs follow their own schedule, given here.
	Every time.Duration
}

// Catalog lists the tasks in the order the console shows them.
func Catalog() []Def {
	return []Def{
		{AuditCheckpoints, time.Minute},
		{DirectorySync, time.Minute},
		{LostConnections, time.Minute},
		{UnreportedRotations, time.Minute},
		{AccountScans, time.Minute},
		{CommandReviews, time.Minute},
		{SignInReviews, time.Minute},
		{ConnectionReviews, time.Minute},
		{RecordingText, 30 * time.Second},
		{HistoryErasure, time.Minute},
		{AccessEndNotice, time.Hour},
		{ModuleGrants, time.Hour},
		{UpdateCheck, 12 * time.Hour},
		{UsageReport, 24 * time.Hour},
		{AuditRetention, 24 * time.Hour},
		{RecordingRetention, 24 * time.Hour},
	}
}

// Outcomes of a run.
const (
	OK     = "ok"
	Failed = "failed"
)

// maxError bounds the message kept of a failure.
const maxError = 300

// Recorder writes the runs. A nil Recorder records nothing.
type Recorder struct {
	db  *store.DB
	log *slog.Logger
}

// New returns a recorder on db; log reports failures to record.
func New(db *store.DB, log *slog.Logger) *Recorder {
	if db == nil {
		return nil
	}
	return &Recorder{db: db, log: log}
}

// Done records a run of task that started at started and ends now,
// having handled count items; err is its failure, nil when it worked.
func (r *Recorder) Done(ctx context.Context, task string, started time.Time, count int, err error) {
	if r == nil || ctx.Err() != nil {
		return
	}
	ended := time.Now()
	outcome, msg, fails := OK, "", 0
	var failedAt *time.Time
	if err != nil {
		outcome, msg, fails, failedAt = Failed, clip(err.Error()), 1, &ended
	}
	werr := r.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO background_tasks AS t (name, last_started_at, last_ended_at, last_outcome, last_count,
				last_failure_at, last_error, runs, failures)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)
			ON CONFLICT (name) DO UPDATE SET last_started_at = excluded.last_started_at, last_ended_at = excluded.last_ended_at,
				last_outcome = excluded.last_outcome, last_count = excluded.last_count,
				last_failure_at = coalesce(excluded.last_failure_at, t.last_failure_at),
				last_error = CASE WHEN excluded.last_outcome = 'failed' THEN excluded.last_error ELSE t.last_error END,
				runs = t.runs + 1, failures = t.failures + excluded.failures`,
			task, started, ended, outcome, max(count, 0), failedAt, msg, fails)
		return err
	})
	if werr != nil && ctx.Err() == nil && r.log != nil {
		r.log.WarnContext(ctx, "background task run not recorded", "task", task, "error", werr.Error())
	}
}

// clip keeps the first line of msg, at most maxError characters.
func clip(msg string) string {
	msg, _, _ = strings.Cut(strings.TrimSpace(msg), "\n")
	if utf8.RuneCountInString(msg) <= maxError {
		return msg
	}
	r := []rune(msg)
	return string(r[:maxError-1]) + "…"
}

// Task is a task as the console shows it.
type Task struct {
	Name  string
	Every time.Duration
	// Ran is false for a task with no run recorded: turned off, not
	// configured, or not due yet.
	Ran           bool
	LastStarted   time.Time
	LastEnded     time.Time
	LastOutcome   string
	LastCount     int64
	LastFailureAt *time.Time
	LastError     string
	Runs          int64
	Failures      int64
	// Late reports that a task that runs on its own has not ended a run
	// for more than twice its interval and five minutes.
	Late bool
}

// List returns every task of the catalog with its last run, at now.
func (r *Recorder) List(ctx context.Context, now time.Time) ([]Task, error) {
	runs := map[string]Task{}
	err := r.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name, last_started_at, last_ended_at, last_outcome, last_count, last_failure_at,
			last_error, runs, failures FROM background_tasks`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Task
			if err := rows.Scan(&t.Name, &t.LastStarted, &t.LastEnded, &t.LastOutcome, &t.LastCount, &t.LastFailureAt,
				&t.LastError, &t.Runs, &t.Failures); err != nil {
				return err
			}
			t.Ran = true
			runs[t.Name] = t
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make([]Task, 0, len(Catalog()))
	for _, d := range Catalog() {
		t := runs[d.Name]
		t.Name, t.Every = d.Name, d.Every
		t.Late = t.Ran && now.Sub(t.LastEnded) > 2*d.Every+5*time.Minute
		out = append(out, t)
	}
	return out, nil
}
