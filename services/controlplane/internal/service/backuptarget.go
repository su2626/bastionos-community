// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/backuptarget"
)

// BackupTargetCommand is "backup-target" (ADR-0155): it copies the
// encrypted archives of "bastionos backup" off the host, to an
// S3-compatible bucket or an SFTP server, lists them, fetches one back and
// removes the oldest. The host's bastionos command runs it in a one-shot
// container of this image; the target is read from BASTION_BACKUP_*, its
// secrets from files. It never sees the backup's passphrase nor anything
// in clear: the archives are encrypted before they get here.
var BackupTargetCommand = app.Command{
	Name:    "backup-target",
	Summary: "off-host copies of the backups: check, host-key, put, list, get, delete (ADR-0155)",
	Run:     runBackupTarget,
}

const backupTargetUsage = `usage: controlplane backup-target check
       controlplane backup-target host-key            (SFTP: the server key's fingerprint, to confirm)
       controlplane backup-target put NAME FILE
       controlplane backup-target list                (name, size, modified; oldest first)
       controlplane backup-target get NAME            (to stdout)
       controlplane backup-target delete NAME...`

func runBackupTarget(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(env.Stderr, backupTargetUsage)
		return 2
	}
	sub, args := args[0], args[1:]
	arity := map[string]func(int) bool{
		"check": func(n int) bool { return n == 0 }, "host-key": func(n int) bool { return n == 0 },
		"put": func(n int) bool { return n == 2 }, "list": func(n int) bool { return n == 0 },
		"get": func(n int) bool { return n == 1 }, "delete": func(n int) bool { return n >= 1 },
	}
	if ok, known := arity[sub]; !known || !ok(len(args)) {
		fmt.Fprintln(env.Stderr, backupTargetUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "backup-target %s: %v\n", sub, err)
		return 1
	}

	if sub == "host-key" {
		c := backuptarget.SFTPConfig{
			Host: env.Config.String("BACKUP_SFTP_HOST", ""),
			Port: env.Config.Int("BACKUP_SFTP_PORT", 22),
		}
		hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		fp, err := backuptarget.HostKeyFingerprint(hctx, c)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(env.Stdout, fp)
		return 0
	}

	cfg := backuptarget.Load(env.Config)
	if err := env.Config.Err(); err != nil {
		return fail(err)
	}
	t, err := backuptarget.Open(ctx, cfg)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = t.Close() }()

	switch sub {
	case "check":
		if err := t.Check(ctx); err != nil {
			return fail(err)
		}
		fmt.Fprintln(env.Stdout, "ok")
	case "put":
		f, err := os.Open(args[1]) // #nosec G304 -- the archive the host's bastionos command mounted
		if err != nil {
			return fail(err)
		}
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		if err != nil {
			return fail(err)
		}
		if err := t.Put(ctx, args[0], f, st.Size()); err != nil {
			return fail(err)
		}
	case "list":
		objs, err := t.List(ctx)
		if err != nil {
			return fail(err)
		}
		for _, o := range objs {
			fmt.Fprintf(env.Stdout, "%s\t%d\t%s\n", o.Name, o.Size, o.Modified.UTC().Format(time.RFC3339))
		}
	case "get":
		if err := t.Get(ctx, args[0], env.Stdout); err != nil {
			return fail(err)
		}
	case "delete":
		for _, name := range args {
			if err := t.Delete(ctx, name); err != nil {
				return fail(err)
			}
		}
	}
	return 0
}
