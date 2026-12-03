// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package idempotency replays the first response of a creating request
// retried with the same Idempotency-Key (ADR-0017).
//
// A record is keyed by user, operation and key, and remembers a hash of the
// request: the same key with a different request is refused, so a key
// cannot be used to read another request's result. Records expire after
// TTL. Two concurrent first attempts are serialized by an advisory lock, so
// the operation runs once. The operation and its record share one
// transaction and one connection.
package idempotency

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TTL is how long a key is remembered.
const TTL = 24 * time.Hour

// ErrKeyReused is returned when a key comes back with a different request.
var ErrKeyReused = errors.New("idempotency key reused with a different request")

// Response is what is replayed.
type Response struct {
	Status   int
	Body     []byte
	Location string
}

// Store keeps idempotency records.
type Store struct {
	db  *store.DB
	now func() time.Time
}

// New returns a store on db.
func New(db *store.DB) *Store { return &Store{db: db, now: time.Now} }

// Op is the operation run once per key. It writes through tx, so its
// effects and the replay record commit together: a crash or a cancelled
// request leaves either both or neither. Op runs in a savepoint: a failed
// statement does not abort the outer transaction, and the effects of an
// error response (status 400 or more) are discarded.
type Op func(ctx context.Context, tx pgx.Tx) (Response, error)

// Do returns the recorded response of (user, operation, key) when the same
// request was seen within TTL, and otherwise runs fn and records its
// response, in one transaction. fn's error is returned and nothing is
// recorded, so a failed attempt can be retried. An empty key runs fn
// without recording.
//
// org is the scope of the transaction (store.DB.InOrg), uuid.Nil for the
// system scope. It is part of the request: the same key and body sent to
// another organization is a different request.
func (s *Store) Do(ctx context.Context, org, user uuid.UUID, operation, key string, request []byte, fn Op,
) (resp Response, replayed bool, err error) {
	hash := sha256.Sum256(append([]byte(operation+"\x00"+org.String()+"\x00"), request...))
	inTx := s.db.InSystem
	if org != uuid.Nil {
		inTx = func(ctx context.Context, fn func(pgx.Tx) error) error { return s.db.InOrg(ctx, org, fn) }
	}
	err = inTx(ctx, func(tx pgx.Tx) error {
		if key == "" {
			resp, err = run(ctx, tx, fn)
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))",
			"bastionos:idempotency:"+user.String()+":"+operation+":"+key); err != nil {
			return err
		}
		var stored []byte
		var location *string
		err := tx.QueryRow(ctx, `SELECT request_hash, status, body, location FROM idempotency_records
			WHERE user_id = $1 AND operation = $2 AND key = $3 AND created_at > $4`,
			user, operation, key, s.now().Add(-TTL)).Scan(&stored, &resp.Status, &resp.Body, &location)
		switch {
		case err == nil:
			if string(stored) != string(hash[:]) {
				return ErrKeyReused
			}
			if location != nil {
				resp.Location = *location
			}
			replayed = true
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if resp, err = run(ctx, tx, fn); err != nil {
			return err
		}
		var loc *string
		if resp.Location != "" {
			loc = &resp.Location
		}
		// Drop this key's expired record and, opportunistically, every
		// expired record.
		_, err = tx.Exec(ctx, `DELETE FROM idempotency_records
			WHERE (user_id = $1 AND operation = $2 AND key = $3) OR created_at <= $4`,
			user, operation, key, s.now().Add(-TTL))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO idempotency_records (user_id, operation, key, request_hash, status, body, location, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, user, operation, key, hash[:], resp.Status, resp.Body, loc, s.now())
		return err
	})
	return resp, replayed, err
}

// run executes fn in a savepoint, kept only for a successful response.
func run(ctx context.Context, tx pgx.Tx, fn Op) (Response, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return Response{}, err
	}
	resp, err := fn(ctx, sp)
	if err != nil || resp.Status >= 400 {
		if rbErr := sp.Rollback(ctx); rbErr != nil && err == nil {
			err = rbErr
		}
		return resp, err
	}
	return resp, sp.Commit(ctx)
}
