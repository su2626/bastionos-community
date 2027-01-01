// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// AdminCommand is the break-glass administration command (ADR-0019). The
// account it sets up is bound to org_admin in its organization (ADR-0020). It
// runs on the server with database access only, so it works when the API,
// an identity provider or every administrator account is unavailable.
var AdminCommand = app.Command{
	Name:    "admin",
	Summary: "break-glass administration: set-password (creates or recovers an org_admin account), reset-mfa, reseal-mfa, panic",
	Run:     runAdmin,
}

// progName is the binary as actually invoked, so the help prints a command
// that can be run as is. The service container images install every service
// binary as "service" (build/docker/go-service.Dockerfile), while a local
// Makefile build names it after the service (e.g. "controlplane"); hard-coding
// one gave operators a break-glass command that failed in the container.
func progName() string {
	if len(os.Args) == 0 {
		return "service"
	}
	if p := filepath.Base(os.Args[0]); p != "" && p != "." && p != string(filepath.Separator) {
		return p
	}
	return "service"
}

// adminUsage is the break-glass usage, with the real program name.
func adminUsage() string {
	p := progName()
	return "usage:\n" +
		"  " + p + " admin set-password --username NAME [--display-name NAME] [--org SLUG] [--password-file FILE]\n" +
		"  " + p + " admin reset-mfa --username NAME\n" +
		"  " + p + " admin reseal-mfa\n" +
		"  " + p + " admin panic status\n" +
		"  " + p + " admin panic freeze --reason TEXT\n" +
		"  " + p + " admin panic lift --reason TEXT"
}

func runAdmin(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) > 0 && args[0] == "reset-mfa" {
		return runResetMFA(ctx, env, args[1:])
	}
	if len(args) > 0 && args[0] == "reseal-mfa" {
		return runResealMFA(ctx, env, args[1:])
	}
	if len(args) > 0 && args[0] == "panic" {
		return runPanic(ctx, env, args[1:])
	}
	if len(args) == 0 || args[0] != "set-password" {
		fmt.Fprintln(env.Stderr, adminUsage())
		return 2
	}
	fs := flag.NewFlagSet("admin set-password", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	username := fs.String("username", "", "user to create or update (required)")
	displayName := fs.String("display-name", "", "display name when the user is created (default: the username)")
	org := fs.String("org", "system", "organization the user is made a member of")
	passwordFile := fs.String("password-file", "", "file holding the password; standard input when empty or -")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *username == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	password, err := readPassword(*passwordFile, os.Stdin)
	if err != nil {
		env.Logger.Error("cannot read the password", "error", err.Error())
		return 1
	}
	if err := auth.CheckPolicy(*username, password); err != nil {
		env.Logger.Error("password rejected", "reason", err.Error())
		return 1
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	res, err := setPassword(ctx, db, env, *org, *username, *displayName, password)
	if err != nil {
		env.Logger.Error("set-password failed", "error", err.Error())
		return 1
	}
	return writeJSON(env.Stdout, res)
}

// openAdminDB opens the database of a break-glass command and checks that
// its schema is current.
func openAdminDB(ctx context.Context, env app.CommandEnv) (*store.DB, bool) {
	cfg := store.LoadConfig(env.Config)
	if cfg == nil {
		env.Config.Fail("BASTION_DATABASE_URL: required")
	}
	if err := env.Config.Err(); err != nil {
		env.Logger.Error("invalid configuration", "error", err.Error())
		return nil, false
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		env.Logger.Error("database", "error", err.Error())
		return nil, false
	}
	if err := db.RequireCurrent(ctx); err != nil {
		db.Close()
		env.Logger.Error("database schema", "error", err.Error())
		return nil, false
	}
	return db, true
}

// runResetMFA removes a user's second factor and revokes their sessions
// (ADR-0022). It needs only the database: OpenBao may be the reason the
// user cannot sign in.
func runResetMFA(ctx context.Context, env app.CommandEnv, args []string) int {
	fs := flag.NewFlagSet("admin reset-mfa", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	username := fs.String("username", "", "user whose second factor is removed (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *username == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	res, err := resetMFA(ctx, db, env, *username)
	if err != nil {
		env.Logger.Error("reset-mfa failed", "error", err.Error())
		return 1
	}
	return writeJSON(env.Stdout, res)
}

func resetMFA(ctx context.Context, db *store.DB, env app.CommandEnv, username string) (map[string]any, error) {
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorSystem, Display: "controlplane admin reset-mfa"})
	user, err := iam.New(db).GetUserByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("user %q: %w", username, err)
	}
	had, err := mfa.New(db, nil).Reset(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	env.Logger.Warn("break-glass second factor reset", "user_id", user.ID, "username", user.Username, "removed", had)
	return map[string]any{"user_id": user.ID, "username": user.Username, "removed": had}, nil
}

func setPassword(ctx context.Context, db *store.DB, env app.CommandEnv, orgSlug, username, displayName, password string) (map[string]any, error) {
	// Break-glass changes are attributed to the command, run by whoever
	// holds the database credentials on the host.
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorSystem, Display: "controlplane admin set-password"})
	dir := iam.New(db)
	org, err := dir.GetOrganizationBySlug(ctx, orgSlug)
	if err != nil {
		return nil, fmt.Errorf("organization %q: %w", orgSlug, err)
	}
	created := false
	user, err := dir.GetUserByUsername(ctx, username)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		if displayName == "" {
			displayName = username
		}
		if user, err = dir.CreateMember(ctx, org.ID, iam.UserCreate{Username: username, DisplayName: displayName}); err != nil {
			return nil, fmt.Errorf("create user: %w", err)
		}
		created = true
	case err != nil:
		return nil, err
	default:
		if err := dir.AddMember(ctx, org.ID, user.ID); err != nil {
			return nil, fmt.Errorf("membership: %w", err)
		}
		if user.Status != iam.StatusActive {
			if user, err = dir.SetUserStatus(ctx, user.ID, iam.StatusActive); err != nil {
				return nil, fmt.Errorf("enable user: %w", err)
			}
		}
	}
	svc, err := auth.New(ctx, db, auth.DefaultConfig(), env.Logger)
	if err != nil {
		return nil, err
	}
	if err := svc.SetPassword(ctx, user, password); err != nil {
		return nil, err
	}
	// The break-glass account administers the organization: in the system
	// organization, that is the whole installation.
	if _, err := authz.New(db).Bind(ctx, org.ID, authz.RoleOrgAdmin, user.ID, uuid.Nil, uuid.Nil); err != nil && !errors.Is(err, authz.ErrConflict) {
		return nil, fmt.Errorf("grant %s: %w", authz.RoleOrgAdmin, err)
	}
	// An account created in the system organization (the installer's first
	// administrator) also administers the organization of a fresh
	// installation, the one the console opens: without it, the console
	// opened on an organization the administrator was not a member of.
	// As in migration 0087, that is `main` only while it is active, the
	// only active organization besides the system one, and not in use yet:
	// the command never gives an account rights on an organization that
	// has members, nor on another organization standing in for a disabled
	// `main`. A recovered account keeps its memberships as they are.
	if created && org.IsSystem {
		first, ok, err := dir.InstallationOrganization(ctx)
		if err != nil {
			return nil, fmt.Errorf("installation organization: %w", err)
		}
		if ok {
			if err := dir.AddMember(ctx, first, user.ID); err != nil {
				return nil, fmt.Errorf("membership: %w", err)
			}
			if _, err := authz.New(db).Bind(ctx, first, authz.RoleOrgAdmin, user.ID, uuid.Nil, uuid.Nil); err != nil && !errors.Is(err, authz.ErrConflict) {
				return nil, fmt.Errorf("grant %s: %w", authz.RoleOrgAdmin, err)
			}
		}
	}
	env.Logger.Warn("break-glass password set", "user_id", user.ID, "username", user.Username, "organization", org.Slug, "created", created)
	return map[string]any{"user_id": user.ID, "username": user.Username, "organization": org.Slug, "created": created}, nil
}

// readPassword reads the first line of path, or of stdin when path is
// empty or "-". The password never appears on the command line, where
// other local users could read it.
func readPassword(path string, stdin io.Reader) (string, error) {
	r := stdin
	if path != "" && path != "-" {
		f, err := os.Open(path) // #nosec G304 -- operator-supplied path on the server
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("empty password")
	}
	return line, nil
}

// runPanic is panic mode without the console (ADR-0046): see whether the
// installation is frozen, freeze it, or lift the full freeze without the
// quorum of key holders. Audited with the break-glass actor.
func runPanic(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(env.Stderr, adminUsage())
		return 2
	}
	fs := flag.NewFlagSet("admin panic "+args[0], flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	reason := fs.String("reason", "", "why (required to freeze or lift; shown in the audit log)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (args[0] != "status" && !panicmode.ValidReason(*reason)) {
		fs.Usage()
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	res, err := panicCommand(ctx, panicmode.New(db), args[0], *reason)
	if err != nil {
		env.Logger.Error("panic "+args[0]+" failed", "error", err.Error())
		return 1
	}
	if args[0] != "status" {
		env.Logger.Warn("break-glass panic "+args[0], "result", res)
	}
	return writeJSON(env.Stdout, res)
}

func panicCommand(ctx context.Context, p *panicmode.Store, cmd, reason string) (map[string]any, error) {
	switch cmd {
	case "status":
		full, err := p.InstallationFrozen(ctx)
		if err != nil {
			return nil, err
		}
		q, err := p.Quorum(ctx)
		if err != nil {
			return nil, err
		}
		res := map[string]any{"frozen": full != nil, "quorum_configured": q.Configured, "quorum_armed": q.Armed}
		if full != nil {
			res["freeze_id"], res["frozen_at"], res["reason"] = full.ID, full.CreatedAt, full.Reason
		}
		if q.Configured {
			res["threshold"], res["holders"], res["keys"] = q.Threshold, len(q.Holders), q.Keys()
		}
		return res, nil
	case "freeze":
		f, err := p.FreezeInstallation(ctx, reason, panicmode.Actor{}, nil, nil)
		if f.ID == uuid.Nil {
			return nil, err
		}
		return map[string]any{"frozen": true, "freeze_id": f.ID, "open_connections": f.Terminated,
			"sessions_revoked": f.SessionsRevoked, "incomplete": err != nil}, nil
	case "lift":
		f, err := p.LiftInstallationBreakGlass(ctx, reason)
		if errors.Is(err, panicmode.ErrNotFound) {
			return nil, errors.New("the installation is not frozen")
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"frozen": false, "freeze_id": f.ID, "lift_method": f.LiftMethod}, nil
	}
	return nil, fmt.Errorf("unknown panic command %q (status, freeze, lift)", cmd)
}
