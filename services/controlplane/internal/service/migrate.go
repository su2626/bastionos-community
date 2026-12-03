// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/ext"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// MigrateCommand applies the embedded database migrations. It is run once
// per upgrade before the new control plane serves traffic: a Compose
// one-shot service, or a Helm pre-install/pre-upgrade Job.
var MigrateCommand = MigrateCommandWith(ext.Extensions{})

// MigrateCommandWith is MigrateCommand for a build with its own migrations
// (ADR-0098): they are applied after the core's, in their own ledger.
func MigrateCommandWith(x ext.Extensions) app.Command {
	return app.Command{
		Name:    "migrate",
		Summary: "apply database migrations (--status to only report)",
		Run: func(ctx context.Context, env app.CommandEnv, args []string) int {
			return runMigrate(ctx, env, args, x.Migrations)
		},
	}
}

func runMigrate(ctx context.Context, env app.CommandEnv, args []string, extension iofs.FS) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	statusOnly := fs.Bool("status", false, "report the schema version without changing anything")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := store.LoadConfig(env.Config)
	if cfg == nil {
		env.Config.Fail("BASTION_DATABASE_URL: required")
	}
	if err := env.Config.Err(); err != nil {
		env.Logger.Error("invalid configuration", "error", err.Error())
		return 1
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		env.Logger.Error("database", "error", err.Error())
		return 1
	}
	defer db.Close()
	if *statusOnly {
		st, err := db.Status(ctx)
		if err != nil {
			env.Logger.Error("schema status", "error", err.Error())
			return 1
		}
		out := map[string]any{"database_version": st.Database, "binary_version": st.Binary, "current": st.Database >= st.Binary}
		if extension != nil {
			xs, err := db.ExtensionStatus(ctx, extension)
			if err != nil {
				env.Logger.Error("enterprise schema status", "error", err.Error())
				return 1
			}
			out["enterprise_database_version"], out["enterprise_binary_version"] = xs.Database, xs.Binary
			out["current"] = st.Database >= st.Binary && xs.Database >= xs.Binary
		}
		return writeJSON(env.Stdout, out)
	}
	env.Logger.Info("migrating", "database", cfg.Redacted())
	res, err := db.Migrate(ctx)
	if err != nil {
		env.Logger.Error("migration failed", "error", err.Error())
		return 1
	}
	env.Logger.Info("migrated", "from", res.From, "to", res.To, "applied", len(res.Applied))
	out := map[string]any{"from": res.From, "to": res.To, "applied": res.Applied}
	if extension != nil {
		xr, err := db.MigrateExtension(ctx, extension)
		if err != nil {
			env.Logger.Error("enterprise migration failed", "error", err.Error())
			return 1
		}
		env.Logger.Info("enterprise migrated", "from", xr.From, "to", xr.To, "applied", len(xr.Applied))
		out["enterprise"] = map[string]any{"from": xr.From, "to": xr.To, "applied": xr.Applied}
	}
	return writeJSON(env.Stdout, out)
}

func writeJSON(w io.Writer, v any) int {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Fprintln(w, "cannot encode output")
		return 1
	}
	return 0
}
