// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package rotation changes database passwords that a premium module asked
// to rotate (ADR-0139, docs/features/PASSWORD-ROTATION.md). Each claimer
// asks the control plane for the oldest waiting rotation of the protocols
// the gateway rotates, a grant of mode rotate decided for the user it runs
// as; the protocol's engine signs in with the current password and changes
// it; the new password is checked by signing in with it. Nothing is
// recorded: a rotation's statement holds the password, and no person
// typed it.
package rotation

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// ControlPlane hands out rotations and records what became of them.
type ControlPlane interface {
	ClaimRotation(ctx context.Context, wait time.Duration, protocols []string) (dbcore.Grant, bool, error)
	Rotation(ctx context.Context, g dbcore.Grant, outcome, reason string) error
	Start(ctx context.Context, g dbcore.Grant) error
	End(ctx context.Context, g dbcore.Grant, failed bool, reason string) error
}

// Outcomes.
const (
	Succeeded = "succeeded"
	Failed    = "failed"
	Uncertain = "uncertain"
)

// Reasons: codes, not credentials.
//
//nolint:gosec // G101 matches the word password in these names
const (
	ReasonRefusedGrant  = "control_plane_refused"
	ReasonCredential    = "credential_unavailable"
	ReasonSignIn        = "sign_in_refused"
	ReasonStatement     = "statement_refused"
	ReasonLost          = "change_connection_lost"
	ReasonNewRefused    = "new_password_refused"
	ReasonVerifyUnreach = "verify_unreachable"
	ReasonUnreachable   = "server_unreachable"
	ReasonTLSUnverified = "server_tls_unverified"
)

// Pacing.
const (
	claimWait    = 10 * time.Second // below the client's timeout
	claimBackoff = time.Minute
	timeout      = 2 * time.Minute
	reportTries  = 4
)

// Worker rotates the passwords of the protocols it has an engine for.
type Worker struct {
	CP      ControlPlane
	Vault   dbcore.Unwrapper
	Engines map[string]dbcore.RotationEngine
	Log     *slog.Logger
}

// Protocols are the protocols w rotates, sorted.
func (w *Worker) Protocols() []string {
	out := make([]string, 0, len(w.Engines))
	for p := range w.Engines {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Run claims and makes rotations, workers at a time, until ctx ends.
func (w *Worker) Run(ctx context.Context, workers int) {
	if workers <= 0 || len(w.Engines) == 0 {
		return
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() { w.claim(ctx) })
	}
	wg.Wait()
}

func (w *Worker) claim(ctx context.Context) {
	pause := time.Duration(0)
	protocols := w.Protocols()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		cctx, cancel := context.WithTimeout(ctx, claimWait+10*time.Second)
		g, found, err := w.CP.ClaimRotation(cctx, claimWait, protocols)
		cancel()
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			pause = min(max(2*pause, time.Second), claimBackoff)
			w.Log.Warn("rotation claim failed", "error", err.Error(), "retry_in", pause.String())
			continue
		case !found:
			pause = 0
			continue
		}
		pause = 0
		w.Make(ctx, g)
	}
}

// Make makes the rotation of g and reports it.
func (w *Worker) Make(ctx context.Context, g dbcore.Grant) {
	log := w.Log.With("connection_id", g.ID)
	if g.Rotation != nil {
		log = log.With("rotation_id", g.Rotation.ID, "protocol", g.Rotation.Protocol)
	}
	// It goes on while the gateway stops: it must be reported.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	outcome, reason := w.rotate(rctx, g, log)
	w.report(g, outcome, reason, log)
	ectx, ecancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer ecancel()
	if err := w.CP.End(ectx, g, outcome != Succeeded, "rotation_"+outcome); err != nil {
		log.Warn("rotation connection not ended", "error", err.Error())
	}
	log.Info("database rotation ended", "outcome", outcome, "reason", reason)
}

func (w *Worker) rotate(ctx context.Context, g dbcore.Grant, log *slog.Logger) (outcome, reason string) {
	if g.Mode != dbcore.ModeRotate || g.Rotation == nil || g.Rotation.Method != "database" || g.CredentialType != "password" ||
		!slices.Contains(g.Actions, "connect") {
		return Failed, ReasonRefusedGrant
	}
	eng, ok := w.Engines[g.Rotation.Protocol]
	if !ok {
		return Failed, ReasonRefusedGrant
	}
	current, err := dbcore.Password(ctx, w.Vault, g)
	if err != nil {
		log.Warn("rotation: current password unavailable", "error", err.Error())
		return Failed, ReasonCredential
	}
	secret, err := w.Vault.UnwrapKV(ctx, g.Rotation.NewPassword)
	next := secret["password"]
	if err != nil || next == "" {
		log.Warn("rotation: new password unavailable")
		return Failed, ReasonCredential
	}
	if err := w.CP.Start(ctx, g); err != nil {
		log.Warn("rotation: connection start refused", "error", err.Error())
		return Failed, ReasonRefusedGrant
	}
	err = eng.Change(ctx, g, current, next)
	failure := ReasonNewRefused
	switch {
	case errors.Is(err, dbcore.ErrRotationUnreachable):
		log.Warn("rotation: database server unreachable", "error", err.Error())
		return Failed, targetguard.Reason(err, ReasonUnreachable)
	case errors.Is(err, dbcore.ErrRotationSignIn):
		log.Warn("rotation: the current password did not sign in", "error", err.Error())
		return Failed, ReasonSignIn
	case errors.Is(err, dbcore.ErrRotationNeedsVerifiedTLS):
		log.Warn("rotation: the server needs verified TLS (BASTION_DB_SERVER_TLS=verify-full)", "error", err.Error())
		return Failed, ReasonTLSUnverified
	case errors.Is(err, dbcore.ErrRotationRefused):
		log.Warn("rotation: the server refused the change", "error", err.Error())
		return Failed, ReasonStatement
	case err != nil:
		// Cut short after the statement went: which password signs in
		// settles it.
		log.Warn("rotation: the change was cut short", "error", err.Error())
		failure = ReasonLost
	}
	verr := eng.SignIn(ctx, g, next)
	if verr == nil {
		return Succeeded, ""
	}
	log.Warn("rotation: the new password did not sign in", "error", verr.Error())
	if !errors.Is(verr, dbcore.ErrRotationSignIn) {
		if err != nil {
			return Uncertain, ReasonLost
		}
		return Uncertain, ReasonVerifyUnreach
	}
	if oerr := eng.SignIn(ctx, g, current); oerr == nil {
		return Failed, failure
	}
	return Uncertain, failure
}

// report reports the outcome, trying again a few times when the control
// plane does not answer; its sweep records the rotation as uncertain when
// nobody reports.
func (w *Worker) report(g dbcore.Grant, outcome, reason string, log *slog.Logger) {
	var err error
	for i := range reportTries {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = w.CP.Rotation(cctx, g, outcome, reason)
		cancel()
		if err == nil || dbcore.Code(err) != "" {
			break
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	if err != nil {
		log.Error("rotation outcome not reported", "outcome", outcome, "reason", reason, "error", err.Error())
	}
}
