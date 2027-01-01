// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package recstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Moving recordings to the chosen storage: each one is copied, compared
// with the SHA-256 its gateway reported, declared at its new place, then
// deleted from the former one. Stopped at any point, it goes on where it
// was: a copy not declared is made again, a former copy not deleted stays
// noted with the recording.

// Audit schemas of a move.
const (
	MoveChanged = "bastionos.audit.installation.recording_move/v1"
)

const (
	moveTick  = 30 * time.Second
	moveLease = 3 * time.Minute
	moveBatch = 100
	// moveRetry is how long a move waits after a storage stopped
	// answering, and moveGiveUp how many failures in a row tell so.
	moveRetry  = 5 * time.Minute
	moveGiveUp = 5
)

// StartMove asks for the recordings kept elsewhere to be moved.
func (s *Service) StartMove(ctx context.Context, by iam.User) (Settings, error) {
	st, err := s.Settings(ctx)
	switch {
	case err != nil:
		return st, err
	case !s.Enabled():
		return st, ErrNoRecording
	case st.Move.State == MoveRunning:
		return st, ErrMoving
	case st.Elsewhere == 0 && st.Left == 0:
		return st, ErrNothingToMove
	}
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE recording_storage_settings SET move_state = 'running', move_by = $1, move_started = $2,
			move_ended = NULL, moved = 0, move_failed = 0, move_error = '' WHERE move_state <> 'running'`, by.ID, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrMoving
		}
		return auditMove(ctx, tx, audit.UserActor(by.ID, by.Username), map[string]any{"state": "started", "recordings": st.Elsewhere, "bytes": st.ElsewhereBytes})
	}); err != nil {
		return st, err
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return s.Settings(ctx)
}

// StopMove stops the move after the recording under way. What was moved
// stays where it is.
func (s *Service) StopMove(ctx context.Context, by iam.User) (Settings, error) {
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var moved int64
		err := tx.QueryRow(ctx, `UPDATE recording_storage_settings SET move_state = 'stopped', move_ended = $1, lease_owner = NULL, lease_until = NULL
			WHERE move_state = 'running' RETURNING moved`, s.now()).Scan(&moved)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return auditMove(ctx, tx, audit.UserActor(by.ID, by.Username), map[string]any{"state": "stopped", "moved": moved})
	}); err != nil {
		return Settings{}, err
	}
	return s.Settings(ctx)
}

func auditMove(ctx context.Context, tx pgx.Tx, actor audit.Actor, data map[string]any) error {
	return audit.Append(ctx, tx, audit.Event{Schema: MoveChanged, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
		Target: map[string]string{"resource": "recording_storage"}, Data: data})
}

// Run moves recordings when asked to, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(moveTick)
	defer t.Stop()
	var notBefore time.Time
	for {
		if time.Now().After(notBefore) {
			again, err := s.MovePass(ctx)
			if err != nil && ctx.Err() == nil {
				s.log.WarnContext(ctx, "moving recordings", "error", err.Error())
			}
			if again {
				notBefore = time.Now().Add(moveRetry)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
			notBefore = time.Time{}
		}
	}
}

// lease takes, or keeps, the move for this control plane. It is false when
// no move runs, or another control plane does it.
func (s *Service) lease(ctx context.Context) (bool, error) {
	var ok bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		now := s.now()
		tag, err := tx.Exec(ctx, `UPDATE recording_storage_settings SET lease_owner = $1, lease_until = $2
			WHERE move_state = 'running' AND (lease_owner IS NULL OR lease_owner = $1 OR lease_until < $3)`, s.instance, now.Add(moveLease), now)
		ok = tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

type movable struct {
	id, org  uuid.UUID
	from     uuid.UUID
	key      string
	size     int64
	sha      string
	copyLeft bool
	leftIn   uuid.UUID
}

// mover is one pass of a move.
type mover struct {
	s     *Service
	same  map[[2]uuid.UUID]bool
	moved int64
	fail  int64
	last  error
	row   int // failures in a row
}

// errStopped: the move was stopped, or taken by another control plane.
var errStopped = errors.New("move stopped")

// errAway: a storage does not answer; the pass ends and is tried again.
var errAway = errors.New("a storage does not answer")

// errContent: a stored object is not the one its gateway reported.
var errContent = errors.New("the stored object is not the one its gateway reported")

// MovePass moves every recording kept elsewhere, when a move was asked for
// and no other control plane does it. again reports that it stopped
// because a storage does not answer: the move goes on later.
func (s *Service) MovePass(ctx context.Context) (again bool, err error) {
	ok, err := s.lease(ctx)
	if err != nil || !ok {
		return false, err
	}
	// The lease is kept while a long copy runs, and the pass ends when it
	// is lost.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		t := time.NewTicker(moveLease / 6)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if ok, err := s.lease(ctx); err == nil && !ok {
					cancel(errStopped)
					return
				}
			}
		}
	}()
	m := &mover{s: s, same: map[[2]uuid.UUID]bool{}}
	err = m.run(ctx)
	switch {
	case errors.Is(err, errStopped) || errors.Is(context.Cause(ctx), errStopped):
		return false, nil
	case ctx.Err() != nil:
		return false, ctx.Err()
	case errors.Is(err, errAway):
		return true, s.note(ctx, m, "")
	case err != nil:
		return true, errors.Join(err, s.note(ctx, m, ""))
	}
	state := MoveDone
	if m.fail > 0 {
		state = MoveFailed
	}
	s.log.InfoContext(ctx, "recordings moved", "moved", m.moved, "failed", m.fail)
	return false, s.note(ctx, m, state)
}

// note records what the pass did; state ends the move when set.
func (s *Service) note(ctx context.Context, m *mover, state string) error {
	msg := ""
	if m.last != nil {
		msg = objectstore.Explain(m.last)
		if r := []rune(msg); len(r) > 400 {
			msg = string(r[:400])
		}
	}
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if state == "" {
			_, err := tx.Exec(ctx, "UPDATE recording_storage_settings SET move_error = $1, lease_owner = NULL, lease_until = NULL WHERE lease_owner = $2", msg, s.instance)
			return err
		}
		var moved int64
		err := tx.QueryRow(ctx, `UPDATE recording_storage_settings SET move_state = $1, move_ended = $2, move_failed = $3, move_error = $4,
			lease_owner = NULL, lease_until = NULL WHERE move_state = 'running' AND lease_owner = $5 RETURNING moved`,
			state, s.now(), m.fail, msg, s.instance).Scan(&moved)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return auditMove(ctx, tx, audit.Actor{Type: audit.ActorSystem, Display: "recording storage"}, map[string]any{"state": state, "moved": moved, "failed": m.fail})
	})
}

func (m *mover) run(ctx context.Context) error {
	orgs, err := m.s.organizations(ctx)
	if err != nil {
		return err
	}
	for _, org := range orgs {
		// By id, each once per pass.
		after := uuid.Nil
		for {
			to, batch, err := m.next(ctx, org, after)
			if err != nil {
				return err
			}
			if len(batch) == 0 {
				break
			}
			for _, r := range batch {
				after = r.id
				if err := m.one(ctx, r, to); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// next lists the recordings of org not in the chosen storage, or with a
// former copy left, and the chosen storage. Those retention is purging are
// left to it.
func (m *mover) next(ctx context.Context, org, after uuid.UUID) (to uuid.UUID, out []movable, err error) {
	if err := m.s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var a *uuid.UUID
		var state string
		if err := tx.QueryRow(ctx, "SELECT active, move_state FROM recording_storage_settings").Scan(&a, &state); err != nil {
			return err
		}
		if state != MoveRunning {
			return errStopped
		}
		if a != nil {
			to = *a
		}
		return nil
	}); err != nil {
		return to, nil, err
	}
	err = m.s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, org_id, coalesce(storage_id, $3), object_key, size_bytes, sha256, copy_left, coalesce(copy_left_in, $3)
			FROM recordings WHERE org_id = $1 AND status = 'stored' AND purge_requested_at IS NULL AND id > $4
			AND (coalesce(storage_id, $3) <> $2 OR copy_left) ORDER BY id LIMIT $5`, org, to, uuid.Nil, after, moveBatch)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (movable, error) {
			var x movable
			return x, r.Scan(&x.id, &x.org, &x.from, &x.key, &x.size, &x.sha, &x.copyLeft, &x.leftIn)
		})
		return err
	})
	return to, out, err
}

// one moves a recording. It returns an error only when the pass must end:
// a recording that cannot be moved is counted, and the others go on.
func (m *mover) one(ctx context.Context, r movable, to uuid.UUID) error {
	moved, err := m.move(ctx, r, to)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		m.fail++
		m.last = err
		if objectstore.Away(err) && !errors.Is(err, errContent) {
			m.row++
		}
		m.s.log.WarnContext(ctx, "a recording could not be moved", "recording", r.id, "error", err.Error())
		if m.row >= moveGiveUp {
			return errAway
		}
		return nil
	}
	m.row = 0
	if !moved {
		return nil
	}
	m.moved++
	return m.s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE recording_storage_settings SET moved = moved + 1, move_error = '' WHERE move_state = 'running' AND lease_owner = $1", m.s.instance)
		if err == nil && tag.RowsAffected() == 0 {
			return errStopped
		}
		return err
	})
}

func (m *mover) move(ctx context.Context, r movable, to uuid.UUID) (bool, error) {
	if r.copyLeft && (r.from == to || r.leftIn != to) {
		// A former copy whose deletion was cut short or refused.
		if err := m.dropCopy(ctx, r, r.leftIn); err != nil {
			return false, err
		}
	}
	if r.from == to {
		return false, nil
	}
	src, err := m.s.storeOf(ctx, r.from)
	if err != nil {
		return false, err
	}
	dst, err := m.s.storeOf(ctx, to)
	if err != nil {
		return false, err
	}
	same, err := m.isSame(ctx, r.from, to, src, dst)
	if err != nil {
		return false, err
	}
	if !same {
		n, sum, err := objectstore.CopyObject(ctx, src, dst, r.key)
		if err == nil && (n != r.size || sum != r.sha) {
			err = fmt.Errorf("%s: %w", r.key, errContent)
			// Not left there: it would pass for the recording's.
			if derr := dst.Erase(ctx, r.key); derr != nil {
				err = errors.Join(err, derr)
			}
		}
		if errors.Is(err, objectstore.ErrNotFound) {
			err = fmt.Errorf("%s: the storage does not hold it: %w", r.key, err)
			if here, herr := m.still(ctx, r); herr == nil && !here {
				return false, nil // purged or erased meanwhile
			}
		}
		if err != nil {
			return false, err
		}
	}
	var ok bool
	if err := m.s.db.InOrg(ctx, r.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT bastionos_recording_moved($1, $2, $3, $4, $5)", r.org, r.id, null(r.from), null(to), same).Scan(&ok)
	}); err != nil {
		return false, err
	}
	if !ok {
		if same {
			return false, nil
		}
		// Purged or erased meanwhile: the copy goes too.
		return false, dst.Erase(ctx, r.key)
	}
	if same {
		return true, nil
	}
	// Moved, whatever becomes of the former copy: it is noted, and another
	// move deletes it.
	if err := m.dropCopy(ctx, r, r.from); err != nil {
		m.fail++
		m.last = err
		m.s.log.WarnContext(ctx, "the former copy of a moved recording is not deleted", "recording", r.id, "error", err.Error())
	}
	return true, nil
}

// still reports whether r is a stored recording where it was.
func (m *mover) still(ctx context.Context, r movable) (bool, error) {
	var n int
	err := m.s.db.InOrg(ctx, r.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM recordings WHERE org_id = $1 AND id = $2 AND status = 'stored'
			AND coalesce(storage_id, $4) = $3`, r.org, r.id, r.from, uuid.Nil).Scan(&n)
	})
	return n == 1, err
}

// dropCopy deletes the former copy of a recording, every version of it.
func (m *mover) dropCopy(ctx context.Context, r movable, in uuid.UUID) error {
	st, err := m.s.storeOf(ctx, in)
	if err != nil {
		return err
	}
	if err := st.Erase(ctx, r.key); err != nil {
		return fmt.Errorf("former copy: %w", err)
	}
	return m.s.db.InOrg(ctx, r.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT bastionos_recording_copy_gone($1, $2, $3)", r.org, r.id, null(in))
		return err
	})
}

// isSame reports whether two storages are one bucket under two names.
func (m *mover) isSame(ctx context.Context, from, to uuid.UUID, src, dst *objectstore.Store) (bool, error) {
	k := [2]uuid.UUID{from, to}
	if v, ok := m.same[k]; ok {
		return v, nil
	}
	v, err := objectstore.Same(ctx, dst, src)
	if err == nil {
		m.same[k] = v
	}
	return v, err
}

func null(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}
