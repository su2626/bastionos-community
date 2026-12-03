// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Rotations a premium module asks for (ADR-0077). Secrets Autopilot asks
// the control plane; no browser opens them. Each gateway that changes
// passwords asks the control plane for the oldest waiting one, a grant
// of mode rotate decided for the user it runs as, changes the password
// as for a manual rotation and reports it on the connection.

// RotationClaimer is a control plane that hands out the rotations
// modules asked for.
type RotationClaimer interface {
	ClaimRotation(ctx context.Context, wait time.Duration) (Grant, bool, error)
}

// Claim pacing.
const (
	// Below the control-plane client's 15 s timeout, with room for the
	// answer: an idle poll ends in 204, not in a cancelled request.
	rotationClaimWait = 10 * time.Second
	rotationClaimMax  = time.Minute // back-off after failures
)

// RunRotations changes the passwords modules asked for, workers at a
// time, until ctx ends. A control plane that cannot hand them out makes
// it return at once.
func (s *Server) RunRotations(ctx context.Context, workers int) {
	claimer, ok := s.CP.(RotationClaimer)
	if _, reports := s.CP.(RotationReporter); !ok || !reports || workers <= 0 {
		return
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.claimRotations(ctx, claimer)
		}()
	}
	wg.Wait()
}

func (s *Server) claimRotations(ctx context.Context, claimer RotationClaimer) {
	pause := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		cctx, cancel := context.WithTimeout(ctx, rotationClaimWait+10*time.Second)
		g, found, err := claimer.ClaimRotation(cctx, rotationClaimWait)
		cancel()
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			pause = min(max(2*pause, time.Second), rotationClaimMax)
			s.Log.Warn("rotation claim failed", "error", err.Error(), "retry_in", pause.String())
			continue
		case !found:
			pause = 0
			continue
		}
		pause = 0
		s.headlessRotate(ctx, g, s.Log.With("connection_id", g.ID, "rotation_id", rotationID(g)))
	}
}

func rotationID(g Grant) string {
	if g.Rotation == nil {
		return ""
	}
	return g.Rotation.ID
}

// headlessRotate makes the rotation of g, claimed for a module, and
// reports it.
func (s *Server) headlessRotate(ctx context.Context, g Grant, log *slog.Logger) {
	reporter, _ := s.CP.(RotationReporter)
	if g.Mode != "rotate" || g.Rotation == nil || !rotatable(g.CredentialType) || !g.May("connect") {
		log.Warn("claimed rotation refused: neither a password nor a key rotation")
		_ = reportRotation(reporter, g, rotationFailed, "control_plane_refused", log)
		s.end(g, true, "control_plane_refused")
		return
	}
	// It goes on while the gateway stops: it must be reported.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotationTimeout)
	defer cancel()
	outcome, reason, cerr := s.rotate(rctx, g, log, func() {})
	if cerr != nil {
		reason, _, _ = connectFailure(cerr)
	}
	_ = reportRotation(reporter, g, outcome, reason, log)
	s.end(g, outcome != rotationSucceeded, "rotation_"+outcome)
	log.Info("scheduled rotation ended", "outcome", outcome, "reason", reason)
}
