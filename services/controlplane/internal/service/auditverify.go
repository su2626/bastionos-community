// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// AuditCommand is "audit verify" (EP-AUD-04, ADR-0054): it verifies audit
// chains and their signed checkpoints with public keys kept outside the
// installation (downloaded beforehand from the console or
// GET /audit-checkpoint-keys). It needs the database only, not OpenBao
// nor the API, so its answer does not rest on the installation it checks.
//
// It is also "audit purge" (EP-AUD-05, ADR-0063), the retention of audit
// events: a dry run unless --apply is given, with the schema owner's
// database login and the control plane's OpenBao identity.
var AuditCommand = app.Command{
	Name:    "audit",
	Summary: "audit chains: \"audit verify\", \"audit purge\" (retention)",
	Run:     runAudit,
}

const auditUsage = `usage: controlplane audit verify --keys FILE [--org SLUG] [--every DURATION]
       controlplane audit purge --older-than DAYSd|off [--org SLUG] [--apply] [--repeat 24h]
(every organization when --org is omitted; purge only reports without --apply)`

func runAudit(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) > 0 && args[0] == "purge" {
		return runAuditPurge(ctx, env, args[1:])
	}
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(env.Stderr, auditUsage)
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	keysPath := fs.String("keys", "", "public keys of the checkpoint signing key, as downloaded (required)")
	orgSlug := fs.String("org", "", "organization to verify; every organization when empty")
	every := fs.Duration("every", audit.DefaultCheckpointEvery, "the installation's BASTION_AUDIT_CHECKPOINT_EVERY")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *keysPath == "" || fs.NArg() != 0 || *every <= 0 {
		fmt.Fprintln(env.Stderr, auditUsage)
		return 2
	}
	raw, err := os.ReadFile(*keysPath) // #nosec G304 -- command-line flag of the operator (audit verify)
	if err != nil {
		fmt.Fprintf(env.Stderr, "audit verify: %v\n", err)
		return 2
	}
	keys, err := audit.ParseKeys(raw)
	if err != nil {
		fmt.Fprintf(env.Stderr, "audit verify: %v\n", err)
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	res, failed, err := verifyAudit(ctx, db, keys, *orgSlug, *every, time.Now())
	if err != nil {
		env.Logger.Error("audit verify failed", "error", err.Error())
		return 1
	}
	if code := writeJSON(env.Stdout, res); code != 0 {
		return code
	}
	if failed {
		return 3
	}
	return 0
}

type orgIntegrity struct {
	Org            string     `json:"org"`
	Status         string     `json:"status"`
	First          int64      `json:"first_seq,omitempty"`
	Events         int64      `json:"events"`
	Checkpoints    int64      `json:"checkpoints"`
	LastCheckpoint *int64     `json:"last_checkpoint_seq,omitempty"`
	LastSignedAt   *time.Time `json:"last_signed_at,omitempty"`
	Unsigned       int64      `json:"unsigned"`
	Detail         string     `json:"detail,omitempty"`
}

// verifyAudit verifies one organization's chain, or every one's; failed
// is true when one is broken or stale.
func verifyAudit(ctx context.Context, db *store.DB, keys audit.Keys, slug string, every time.Duration, now time.Time) (out []orgIntegrity, failed bool, err error) {
	orgs, err := auditOrgs(ctx, db, slug)
	if err != nil {
		return nil, false, err
	}
	for _, o := range orgs {
		in, err := audit.VerifyIntegrity(ctx, db, o.id, keys, nil)
		r := orgIntegrity{Org: o.slug, First: in.First, Events: in.Events, Checkpoints: in.Checkpoints, Unsigned: in.Unsigned}
		if cp := in.LastCheckpoint; cp != nil {
			r.LastCheckpoint, r.LastSignedAt = &cp.Seq, &cp.SignedAt
		}
		switch {
		case errors.Is(err, audit.ErrBroken):
			r.Status, r.Detail = audit.IntegrityBroken, err.Error()
		case err != nil:
			return nil, false, fmt.Errorf("organization %q: %w", o.slug, err)
		default:
			r.Status = in.Status(now, every)
		}
		failed = failed || r.Status != audit.IntegrityOK
		out = append(out, r)
	}
	return out, failed, nil
}

type auditOrg struct {
	id   uuid.UUID
	slug string
}

// auditOrgs is the organization of slug, or every organization.
func auditOrgs(ctx context.Context, db *store.DB, slug string) ([]auditOrg, error) {
	type org = auditOrg
	var orgs []org
	if slug != "" {
		o, err := iam.New(db).GetOrganizationBySlug(ctx, slug)
		if err != nil {
			return nil, fmt.Errorf("organization %q: %w", slug, err)
		}
		orgs = []org{{o.ID, o.Slug}}
	} else {
		err := db.InSystem(ctx, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT id, slug FROM organizations ORDER BY slug")
			if err != nil {
				return err
			}
			orgs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
				var o org
				err := r.Scan(&o.id, &o.slug)
				return o, err
			})
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return orgs, nil
}
