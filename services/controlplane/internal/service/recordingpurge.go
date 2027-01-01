// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// RecordingsCommand is "recordings purge" (ADR-0082): the retention of
// session recordings. Without --apply it only reports what is due. It
// needs the schema owner's database login and the object storage of the
// recordings; not OpenBao, since a deleted object is never decrypted.
var RecordingsCommand = app.Command{
	Name:    "recordings",
	Summary: "session recordings: \"recordings purge\" (retention), \"recordings forget-text\" (search text, ADR-0122), \"recordings check-storage\" and \"recordings copy\" (object storage, ADR-0163), \"recordings storage\" (the one chosen in the console, ADR-0166)",
	Run:     runRecordings,
}

const recordingsUsage = `usage: controlplane recordings purge --older-than DAYSd|off [--org SLUG] [--apply] [--repeat 24h]
       controlplane recordings forget-text [--org SLUG] --apply
       controlplane recordings check-storage          (writes, reads back and deletes an object of BASTION_S3_*)
       controlplane recordings copy                   (from BASTION_SOURCE_S3_* to BASTION_S3_*)
       controlplane recordings storage                (the bucket chosen in the console, nothing without one)
(every organization when --org is omitted; purge only reports without --apply)`

type orgRecordingPurge struct {
	Org string `json:"org"`
	connect.RecordingPurge
	Applied bool `json:"applied"`
}

func runRecordings(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) > 0 && args[0] == "forget-text" {
		return runForgetText(ctx, env, args[1:])
	}
	if len(args) == 1 && args[0] == "check-storage" {
		return runCheckStorage(ctx, env)
	}
	if len(args) == 1 && args[0] == "copy" {
		return runCopyRecordings(ctx, env)
	}
	if len(args) == 1 && args[0] == "storage" {
		return runShowStorage(ctx, env)
	}
	if len(args) == 0 || args[0] != "purge" {
		fmt.Fprintln(env.Stderr, recordingsUsage)
		return 2
	}
	fs := flag.NewFlagSet("recordings purge", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	olderThan := fs.String("older-than", "", "purge recordings that ended before this, in days such as 180d, or off (required)")
	orgSlug := fs.String("org", "", "organization to purge; every organization when empty")
	apply := fs.Bool("apply", false, "purge; without it, only report what is due")
	repeat := fs.Duration("repeat", 0, "purge again at this interval (at least 1h) until stopped; 0 runs once")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *olderThan == "" || fs.NArg() != 0 || *repeat < 0 {
		fmt.Fprintln(env.Stderr, recordingsUsage)
		return 2
	}
	if *repeat > 0 && *repeat < minRepeat {
		fmt.Fprintf(env.Stderr, "recordings purge: --repeat %s: at least %s\n", *repeat, minRepeat)
		return 2
	}
	if *olderThan == "off" {
		env.Logger.Info("recording retention is off: every recording is kept")
		if *repeat > 0 {
			// A scheduled service stays up, so that "up --wait" sees it run.
			<-ctx.Done()
		}
		return 0
	}
	keep, err := parseRetention(*olderThan)
	if err != nil {
		fmt.Fprintf(env.Stderr, "recordings purge: %v\n", err)
		return 2
	}
	var objects connect.ObjectDeleter
	if cfg := objectstore.Load(env.Config); cfg != nil {
		st, err := objectstore.New(cfg)
		if err != nil {
			env.Logger.Error("object storage", "error", err.Error())
			return 1
		}
		objects = st
	}
	if objects == nil && *apply {
		env.Logger.Error("recordings purge --apply needs the recordings' object storage (BASTION_S3_BUCKET and the rest of BASTION_S3_*)")
		return 1
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	if *repeat == 0 {
		out, err := purgeRecordings(ctx, db, objects, *orgSlug, time.Now().Add(-keep), *apply)
		if code := writeJSON(env.Stdout, out); code != 0 {
			return code
		}
		if err != nil {
			env.Logger.Error("recordings purge failed", "error", err.Error())
			return 1
		}
		for _, p := range out {
			if p.Refused > 0 {
				return 3
			}
		}
		return 0
	}
	env.Logger.Info("recording retention scheduled", "older_than", *olderThan, "repeat", repeat.String(), "apply", *apply)
	for {
		// A failed run is logged and tried again at the next interval.
		started := time.Now()
		out, err := purgeRecordings(ctx, db, objects, *orgSlug, started.Add(-keep), *apply)
		if err != nil && ctx.Err() == nil {
			env.Logger.Error("recordings purge failed", "error", err.Error())
		}
		purged, refused := 0, 0
		for _, p := range out {
			purged += int(p.Purged)
			refused += int(p.Refused)
		}
		if *apply {
			runErr := err
			if runErr == nil && refused > 0 {
				runErr = fmt.Errorf("%d recordings refused by the bucket, kept for the next run", refused)
			}
			tasks.New(db, env.Logger).Done(ctx, tasks.RecordingRetention, started, purged, runErr)
		}
		for _, p := range out {
			if p.Refused > 0 {
				env.Logger.Error("recordings purge: objects refused by the bucket, kept for the next run",
					"org", p.Org, "refused", p.Refused, "error", p.Error)
			}
			env.Logger.Info("recordings purge", "org", p.Org, "applied", p.Applied, "due", p.Due,
				"purged", p.Purged, "purged_bytes", p.PurgedBytes)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*repeat):
		}
	}
}

// purgeRecordings purges, or counts, the recordings of one organization
// or of every one.
func purgeRecordings(ctx context.Context, db *store.DB, objects connect.ObjectDeleter, slug string, before time.Time, apply bool) ([]orgRecordingPurge, error) {
	orgs, err := auditOrgs(ctx, db, slug)
	if err != nil {
		return nil, err
	}
	out := []orgRecordingPurge{}
	for _, o := range orgs {
		p, err := connect.PurgeRecordings(ctx, db, objects, o.id, before, apply)
		out = append(out, orgRecordingPurge{Org: o.slug, RecordingPurge: p, Applied: apply && err == nil})
		if err != nil {
			return out, fmt.Errorf("organization %q: %w", o.slug, err)
		}
	}
	return out, nil
}

// runForgetText is "recordings forget-text" (ADR-0122): it deletes the
// searchable text of the recordings, for an installation that turns
// search off. With search on, the control plane indexes them again.
func runForgetText(ctx context.Context, env app.CommandEnv, args []string) int {
	fs := flag.NewFlagSet("recordings forget-text", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	orgSlug := fs.String("org", "", "organization; every organization when empty")
	apply := fs.Bool("apply", false, "delete (required: nothing is done without it)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*apply || fs.NArg() != 0 {
		fmt.Fprintln(env.Stderr, recordingsUsage)
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	orgs, err := auditOrgs(ctx, db, *orgSlug)
	if err != nil {
		env.Logger.Error("recordings forget-text", "error", err.Error())
		return 1
	}
	type forgotten struct {
		Org   string `json:"org"`
		Lines int64  `json:"lines_deleted"`
	}
	out := []forgotten{}
	for _, o := range orgs {
		n, err := connect.ForgetText(ctx, db, o.id)
		if err != nil {
			_ = writeJSON(env.Stdout, out)
			env.Logger.Error("recordings forget-text", "org", o.slug, "error", err.Error())
			return 1
		}
		out = append(out, forgotten{Org: o.slug, Lines: n})
	}
	return writeJSON(env.Stdout, out)
}
