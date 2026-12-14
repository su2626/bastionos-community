// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// parseRetention reads a retention duration: "<days>d" or a Go duration,
// at least audit.MinRetention.
func parseRetention(s string) (time.Duration, error) {
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 1 || days > 100*366 {
			return 0, fmt.Errorf("--older-than %q: a number of days such as 400d", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("--older-than %q: a number of days such as 400d", s)
		}
	}
	if d < audit.MinRetention {
		return 0, fmt.Errorf("--older-than %q: at least one day", s)
	}
	return d, nil
}

type orgPurge struct {
	Org string `json:"org"`
	audit.RetentionPlan
	Applied bool   `json:"applied"`
	Detail  string `json:"detail,omitempty"`
}

// minRepeat is the shortest interval between scheduled purges.
const minRepeat = time.Hour

// runAuditPurge is "audit purge" (ADR-0063). With --repeat, it purges at
// once and then at that interval until stopped: the schedule of Compose,
// whose images have no cron. "--older-than off" turns retention off.
func runAuditPurge(ctx context.Context, env app.CommandEnv, args []string) int {
	fs := flag.NewFlagSet("audit purge", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	olderThan := fs.String("older-than", "", "purge events older than this, in days such as 400d, or off (required)")
	orgSlug := fs.String("org", "", "organization to purge; every organization when empty")
	apply := fs.Bool("apply", false, "purge; without it, only report what would be purged")
	repeat := fs.Duration("repeat", 0, "purge again at this interval (at least 1h) until stopped; 0 runs once")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *olderThan == "" || fs.NArg() != 0 || *repeat < 0 {
		fmt.Fprintln(env.Stderr, auditUsage)
		return 2
	}
	if *repeat > 0 && *repeat < minRepeat {
		fmt.Fprintf(env.Stderr, "audit purge: --repeat %s: at least %s\n", *repeat, minRepeat)
		return 2
	}
	if *olderThan == "off" {
		env.Logger.Info("audit retention is off: every audit event is kept")
		if *repeat > 0 {
			// A scheduled service stays up, so that "up --wait" sees it run.
			<-ctx.Done()
		}
		return 0
	}
	keep, err := parseRetention(*olderThan)
	if err != nil {
		fmt.Fprintf(env.Stderr, "audit purge: %v\n", err)
		return 2
	}
	baoCfg := openbao.Load(env.Config)
	if baoCfg == nil || baoCfg.AuthMethod == "" {
		env.Logger.Error("audit purge needs OpenBao (BASTION_OPENBAO_ADDR and BASTION_OPENBAO_AUTH_METHOD): retention keeps a signed checkpoint as the first event")
		return 1
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	if *repeat == 0 {
		out, failed, err := purgeWithOpenBao(ctx, env, db, baoCfg, *orgSlug, keep, *apply)
		if err != nil {
			env.Logger.Error("audit purge failed", "error", err.Error())
			return 1
		}
		sessionsOK := purgeConsoleSessions(ctx, env, db, *orgSlug, keep, *apply)
		if code := writeJSON(env.Stdout, out); code != 0 {
			return code
		}
		if failed {
			return 3
		}
		if !sessionsOK {
			return 1
		}
		return 0
	}
	env.Logger.Info("audit retention scheduled", "older_than", *olderThan, "repeat", repeat.String(), "apply", *apply)
	for {
		// A failed run is logged and tried again at the next interval: the
		// schedule keeps going, and nothing is purged from a chain that does
		// not verify.
		started := time.Now()
		out, failed, err := purgeWithOpenBao(ctx, env, db, baoCfg, *orgSlug, keep, *apply)
		if err != nil && ctx.Err() == nil {
			env.Logger.Error("audit purge failed", "error", err.Error())
		}
		if *apply {
			purged := 0
			for _, p := range out {
				purged += int(p.Purged)
			}
			runErr := err
			if runErr == nil && failed {
				runErr = errors.New("an audit chain does not verify: nothing purged from it, see the log")
			}
			// Console sessions follow the audit retention (ADR-0126).
			if !purgeConsoleSessions(ctx, env, db, *orgSlug, keep, *apply) && runErr == nil {
				runErr = errors.New("console sessions not purged, see the log")
			}
			tasks.New(db, env.Logger).Done(ctx, tasks.AuditRetention, started, purged, runErr)
		} else {
			purgeConsoleSessions(ctx, env, db, *orgSlug, keep, *apply)
		}
		for _, p := range out {
			switch {
			case p.Detail != "":
				env.Logger.Error("audit purge refused: the chain does not verify", "org", p.Org, "detail", p.Detail)
			default:
				env.Logger.Info("audit purge", "org", p.Org, "applied", p.Applied, "first", p.First,
					"cut", p.Cut, "purged", p.Purged, "due", p.Due, "held_by", p.HeldBy)
			}
		}
		purgeConsoleSessions(ctx, env, db, *orgSlug, keep, *apply)
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*repeat):
		}
	}
}

// purgeConsoleSessions removes, with the audit events, the console
// sessions that ended before the same cut (ADR-0126): they are the
// trail of sign-ins and follow the audit retention. Sessions belong to the
// installation, not to an organization: a purge of one organization
// (--org) leaves them. It reports on the log and returns false on a
// failure.
func purgeConsoleSessions(ctx context.Context, env app.CommandEnv, db *store.DB, slug string, keep time.Duration, apply bool) bool {
	if slug != "" {
		return true
	}
	p, err := auth.PurgeSessions(ctx, db, time.Now().Add(-keep), apply)
	if err != nil {
		if ctx.Err() == nil {
			env.Logger.Error("console sessions not purged", "error", err.Error())
		}
		return false
	}
	env.Logger.Info("console sessions purge", "applied", apply, "due", p.Due, "kept", p.Kept, "purged", p.Purged)
	return true
}

// purgeWithOpenBao logs in to OpenBao, so that a schedule never runs on an
// expired token, and purges (or plans) once.
func purgeWithOpenBao(ctx context.Context, env app.CommandEnv, db *store.DB, cfg *openbao.Config, slug string, keep time.Duration, apply bool) ([]orgPurge, bool, error) {
	bao, err := openbao.NewClient(cfg, Name, env.Logger)
	if err == nil {
		err = bao.LoginWithRetry(ctx, cfg.StartupTimeout)
	}
	if err != nil {
		return nil, false, fmt.Errorf("openbao: %w", err)
	}
	r := audit.NewRetention(db, vault.NewCheckpointSigner(bao), vault.NewCheckpointAnchors(bao))
	return purgeAudit(ctx, db, r, slug, time.Now().Add(-keep), apply)
}

// purgeAudit purges, or plans, the retention of one organization or every
// one; failed is true when a chain that does not verify was left as is.
func purgeAudit(ctx context.Context, db *store.DB, r *audit.Retention, slug string, before time.Time, apply bool) (out []orgPurge, failed bool, err error) {
	orgs, err := auditOrgs(ctx, db, slug)
	if err != nil {
		return nil, false, err
	}
	for _, o := range orgs {
		plan, err := r.Purge(ctx, o.id, before, apply)
		p := orgPurge{Org: o.slug, RetentionPlan: plan, Applied: apply && err == nil}
		switch {
		case errors.Is(err, audit.ErrBroken):
			p.Detail, failed = err.Error(), true
		case err != nil:
			return out, failed, fmt.Errorf("organization %q: %w", o.slug, err)
		}
		out = append(out, p)
	}
	return out, failed, nil
}
