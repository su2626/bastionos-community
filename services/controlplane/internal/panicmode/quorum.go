// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package panicmode

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// The lift quorum (ADR-0046): N key holders, each with their own key, and
// a threshold K. K distinct holders presenting their key within
// ProgressTimeout lift the full freeze, or apply a change of the quorum.

// Bounds of a quorum.
const (
	MinHolders = 2
	MaxHolders = 10
	// ProgressTimeout is how long a lift or a rekey in progress waits for
	// the next holder after the first one presented.
	ProgressTimeout = 15 * time.Minute
	// KeyPrefix starts every key.
	KeyPrefix = "BPK1-"
	keyBytes  = 32
)

// Purposes of a presentation.
const (
	PurposeLift  = "lift"
	PurposeRekey = "rekey"
)

// Errors of the quorum.
var (
	ErrNoQuorum = errors.New("no quorum configured")
	// ErrNotHolder: the user holds no key of the current quorum.
	ErrNotHolder = errors.New("not a key holder")
	// ErrInvalidKey: the key is not the holder's.
	ErrInvalidKey = errors.New("invalid key")
	// ErrKeyExists: the holder already generated their key for this
	// generation.
	ErrKeyExists = errors.New("key already generated")
	// ErrNothingPending: no full freeze to lift, or no change to approve.
	ErrNothingPending = errors.New("nothing to approve")
	// ErrInvalidHolders: holders must be 2 to 10 distinct active users with
	// a confirmed authenticator app, and the threshold between 2 and their
	// number.
	ErrInvalidHolders = errors.New("invalid holders or threshold")
)

var keyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Holder is a key holder of a quorum or a proposal.
type Holder struct {
	User         uuid.UUID
	Username     string
	DisplayName  string
	KeyCreatedAt *time.Time // nil until the holder generated their key
}

// Presentation is a holder who presented their key.
type Presentation struct {
	User     uuid.UUID
	Username string
	At       time.Time
}

// Progress is a lift or a rekey waiting for holders.
type Progress struct {
	Purpose   string
	Subject   uuid.UUID
	Presented []Presentation
	Threshold int
	ExpiresAt time.Time
	// Done is true when this presentation reached the threshold.
	Done bool
}

// Proposal is a change of the quorum waiting for the current holders.
type Proposal struct {
	ID         uuid.UUID
	Threshold  int
	Holders    []Holder
	ProposedBy *uuid.UUID
	ProposedAt time.Time
	Progress   *Progress
}

// Quorum is the current configuration.
type Quorum struct {
	Configured   bool
	Generation   int
	Threshold    int
	Holders      []Holder
	ConfiguredAt time.Time
	ConfiguredBy *uuid.UUID
	// Armed is true when at least Threshold holders generated their key:
	// a full freeze can then be lifted, and a change needs the quorum.
	Armed    bool
	Proposal *Proposal
	Lift     *Progress
}

// Keys counts the holders who generated their key.
func (q Quorum) Keys() int {
	n := 0
	for _, h := range q.Holders {
		if h.KeyCreatedAt != nil {
			n++
		}
	}
	return n
}

// IsHolder reports whether user holds a key of the quorum.
func (q Quorum) IsHolder(user uuid.UUID) bool {
	return slices.ContainsFunc(q.Holders, func(h Holder) bool { return h.User == user })
}

// Quorum returns the current configuration, with the change and the lift
// in progress.
func (s *Store) Quorum(ctx context.Context) (Quorum, error) {
	var q Quorum
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		q, err = s.quorum(ctx, tx, false)
		return err
	})
	return q, err
}

func (s *Store) quorum(ctx context.Context, tx pgx.Tx, lock bool) (Quorum, error) {
	var q Quorum
	if lock {
		// Every change of the quorum and every presentation is serialized
		// on this lock (there may be no quorum row to lock yet).
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('bastionos:panic:quorum'))"); err != nil {
			return q, err
		}
	}
	err := tx.QueryRow(ctx, "SELECT generation, threshold, configured_at, configured_by FROM panic_quorum ORDER BY generation DESC LIMIT 1").Scan(&q.Generation, &q.Threshold, &q.ConfiguredAt, &q.ConfiguredBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return q, nil
	} else if err != nil {
		return q, err
	}
	q.Configured = true
	rows, err := tx.Query(ctx, `SELECT h.user_id, u.username, u.display_name, h.key_created_at FROM panic_holders h
		JOIN users u ON u.id = h.user_id WHERE h.generation = $1 ORDER BY u.username`, q.Generation)
	if err != nil {
		return q, err
	}
	if q.Holders, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Holder, error) {
		var h Holder
		return h, r.Scan(&h.User, &h.Username, &h.DisplayName, &h.KeyCreatedAt)
	}); err != nil {
		return q, err
	}
	q.Armed = q.Keys() >= q.Threshold
	var p Proposal
	var holders []uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id, threshold, holders, proposed_by, proposed_at FROM panic_proposals
		WHERE closed_at IS NULL AND generation = $1`, q.Generation).Scan(&p.ID, &p.Threshold, &holders, &p.ProposedBy, &p.ProposedAt)
	switch {
	case err == nil:
		if p.Holders, err = users(ctx, tx, holders); err != nil {
			return q, err
		}
		if p.Progress, err = s.progress(ctx, tx, PurposeRekey, p.ID, q.Threshold); err != nil {
			return q, err
		}
		q.Proposal = &p
	case !errors.Is(err, pgx.ErrNoRows):
		return q, err
	}
	full, err := activeInstallation(ctx, tx, false)
	if err != nil || full == nil {
		return q, err
	}
	q.Lift, err = s.progress(ctx, tx, PurposeLift, full.ID, q.Threshold)
	return q, err
}

func users(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) ([]Holder, error) {
	rows, err := tx.Query(ctx, "SELECT id, username, display_name FROM users WHERE id = ANY($1) ORDER BY username", ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Holder, error) {
		var h Holder
		return h, r.Scan(&h.User, &h.Username, &h.DisplayName)
	})
}

// progress returns the presentations not yet expired for subject, nil
// when there are none.
func (s *Store) progress(ctx context.Context, tx pgx.Tx, purpose string, subject uuid.UUID, threshold int) (*Progress, error) {
	rows, err := tx.Query(ctx, `SELECT p.user_id, u.username, p.presented_at FROM panic_presentations p JOIN users u ON u.id = p.user_id
		WHERE p.purpose = $1 AND p.subject = $2 ORDER BY p.presented_at`, purpose, subject)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Presentation, error) {
		var p Presentation
		return p, r.Scan(&p.User, &p.Username, &p.At)
	})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	expires := list[0].At.Add(ProgressTimeout)
	if !s.now().Before(expires) {
		return nil, nil
	}
	return &Progress{Purpose: purpose, Subject: subject, Presented: list, Threshold: threshold, ExpiresAt: expires}, nil
}

// checkHolders validates a quorum: 2 to 10 distinct active users, each
// with a confirmed authenticator app (they will need it to present their
// key), and 2 ≤ threshold ≤ their number.
func checkHolders(ctx context.Context, tx pgx.Tx, holders []uuid.UUID, threshold int) error {
	set := map[uuid.UUID]struct{}{}
	for _, h := range holders {
		set[h] = struct{}{}
	}
	if len(set) != len(holders) || len(holders) < MinHolders || len(holders) > MaxHolders || threshold < 2 || threshold > len(holders) {
		return ErrInvalidHolders
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users u JOIN user_totp t ON t.user_id = u.id AND t.confirmed_at IS NOT NULL
		WHERE u.id = ANY($1) AND u.status = 'active'`, holders).Scan(&n); err != nil {
		return err
	}
	if n != len(holders) {
		return ErrInvalidHolders
	}
	return nil
}

// Configure sets the key holders and the threshold. While the current
// quorum is not armed (or there is none) the new one applies at once;
// once armed, it becomes a proposal the current holders must approve
// (PurposeRekey). It reports whether the change applied. Refused while the
// installation is frozen.
func (s *Store) Configure(ctx context.Context, holders []uuid.UUID, threshold int, by Actor, proof Proof) (bool, error) {
	var applied bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		if full, err := activeInstallation(ctx, tx, false); err != nil {
			return err
		} else if full != nil {
			return ErrInstallationFrozen
		}
		if err := checkHolders(ctx, tx, holders, threshold); err != nil {
			return err
		}
		cur, err := s.quorum(ctx, tx, true)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE panic_proposals SET closed_at = $1, outcome = 'superseded' WHERE closed_at IS NULL", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM panic_presentations WHERE purpose = 'rekey'"); err != nil {
			return err
		}
		actor := by.audit()
		ids := make([]string, len(holders))
		for i, h := range holders {
			ids[i] = h.String()
		}
		// Only the first set-up goes without approval. Once a generation
		// has been armed, every change waits for the current holders, even
		// while a new generation is still collecting its keys: otherwise a
		// stolen administrator account could name its own holders in that
		// window.
		var everArmed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM panic_quorum q
				WHERE (SELECT count(*) FROM panic_holders h WHERE h.generation = q.generation AND h.key_hash IS NOT NULL) >= q.threshold)`).
			Scan(&everArmed); err != nil {
			return err
		}
		if !cur.Armed && !everArmed {
			applied = true
			if err := s.newGeneration(ctx, tx, cur.Generation+1, holders, threshold, by.id()); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Event{Schema: QuorumChanged, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
				Data: map[string]any{"generation": cur.Generation + 1, "threshold": threshold, "holders": ids, "approved_by_quorum": false}})
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO panic_proposals (id, generation, threshold, holders, proposed_by, proposed_at)
				VALUES ($1, $2, $3, $4, $5, $6)`, id, cur.Generation, threshold, holders, by.id(), now); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: QuorumProposed, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"proposal_id": id.String()},
			Data:   map[string]any{"generation": cur.Generation, "threshold": threshold, "holders": ids}})
	})
	return applied, err
}

func (s *Store) newGeneration(ctx context.Context, tx pgx.Tx, gen int, holders []uuid.UUID, threshold int, by *uuid.UUID) error {
	if _, err := tx.Exec(ctx, "INSERT INTO panic_quorum (generation, threshold, configured_by, configured_at) VALUES ($1, $2, $3, $4)",
		gen, threshold, by, s.now()); err != nil {
		return err
	}
	for _, h := range holders {
		if _, err := tx.Exec(ctx, "INSERT INTO panic_holders (generation, user_id) VALUES ($1, $2)", gen, h); err != nil {
			return err
		}
	}
	return nil
}

// GenerateKey creates the key of a holder of the current quorum, once per
// generation, and returns it: it is never shown again, and only its hash
// is kept. Refused while the installation is frozen.
func (s *Store) GenerateKey(ctx context.Context, by Actor, proof Proof) (string, error) {
	raw := make([]byte, keyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := KeyPrefix + keyEncoding.EncodeToString(raw)
	sum := sha256.Sum256(raw)
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		if full, err := activeInstallation(ctx, tx, false); err != nil {
			return err
		} else if full != nil {
			return ErrInstallationFrozen
		}
		cur, err := s.quorum(ctx, tx, true)
		if err != nil {
			return err
		}
		if !cur.Configured {
			return ErrNoQuorum
		}
		var created *time.Time
		err = tx.QueryRow(ctx, "SELECT key_created_at FROM panic_holders WHERE generation = $1 AND user_id = $2 FOR UPDATE",
			cur.Generation, by.User).Scan(&created)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotHolder
		} else if err != nil {
			return err
		}
		if created != nil {
			return ErrKeyExists
		}
		if _, err := tx.Exec(ctx, "UPDATE panic_holders SET key_hash = $3, key_created_at = $4 WHERE generation = $1 AND user_id = $2",
			cur.Generation, by.User, sum[:], s.now()); err != nil {
			return err
		}
		actor := by.audit()
		return audit.Append(ctx, tx, audit.Event{Schema: KeyGenerated, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Data: map[string]any{"generation": cur.Generation, "armed": cur.Keys()+1 >= cur.Threshold}})
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// parseKey returns the 32 bytes of a key typed by a holder: the prefix,
// spaces and dashes after it, and case are forgiven.
func parseKey(key string) ([]byte, bool) {
	key = strings.ToUpper(strings.TrimSpace(key))
	if !strings.HasPrefix(key, KeyPrefix) {
		return nil, false
	}
	body := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, key[len(KeyPrefix):])
	raw, err := keyEncoding.DecodeString(body)
	if err != nil || len(raw) != keyBytes {
		return nil, false
	}
	return raw, true
}

// Present records that a holder of the current quorum presented their
// key, for the lift of the full freeze (PurposeLift) or the change waiting
// for approval (PurposeRekey). The presentation that reaches the threshold
// applies it, in the same transaction. Every attempt is audited.
func (s *Store) Present(ctx context.Context, purpose, key, reason string, by Actor, proof Proof) (Progress, error) {
	if purpose != PurposeLift && purpose != PurposeRekey {
		return Progress{}, ErrInvalid
	}
	if purpose == PurposeLift && !ValidReason(reason) {
		return Progress{}, ErrInvalidReason
	}
	raw, ok := parseKey(key)
	var p Progress
	var refused string
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		cur, err := s.quorum(ctx, tx, true)
		if err != nil {
			return err
		}
		if !cur.Configured {
			return ErrNoQuorum
		}
		var hash []byte
		err = tx.QueryRow(ctx, "SELECT key_hash FROM panic_holders WHERE generation = $1 AND user_id = $2", cur.Generation, by.User).Scan(&hash)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotHolder
		case err != nil:
			return err
		}
		if !ok || hash == nil {
			refused = "invalid_key"
			return ErrInvalidKey
		}
		sum := sha256.Sum256(raw)
		if subtle.ConstantTimeCompare(sum[:], hash) != 1 {
			refused = "invalid_key"
			return ErrInvalidKey
		}
		var subject uuid.UUID
		var full *Freeze
		switch purpose {
		case PurposeLift:
			if full, err = activeInstallation(ctx, tx, true); err != nil {
				return err
			}
			if full == nil {
				return ErrNothingPending
			}
			subject = full.ID
		case PurposeRekey:
			// A new generation voids every key, and no key can be
			// generated while frozen: a rekey now would leave only the
			// break-glass command to lift the freeze.
			if full, err = activeInstallation(ctx, tx, false); err != nil {
				return err
			}
			if full != nil {
				return ErrInstallationFrozen
			}
			if cur.Proposal == nil {
				return ErrNothingPending
			}
			subject = cur.Proposal.ID
		}
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		now := s.now()
		// Presentations for another subject, or older than the timeout
		// since the first one, are void.
		if _, err := tx.Exec(ctx, `DELETE FROM panic_presentations WHERE purpose = $1 AND (subject <> $2 OR generation <> $3
				OR (SELECT min(presented_at) FROM panic_presentations WHERE purpose = $1 AND subject = $2) <= $4)`,
			purpose, subject, cur.Generation, now.Add(-ProgressTimeout)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO panic_presentations (purpose, subject, generation, user_id, presented_at)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, purpose, subject, cur.Generation, by.User, now); err != nil {
			return err
		}
		pr, err := s.progress(ctx, tx, purpose, subject, cur.Threshold)
		if err != nil {
			return err
		}
		if pr == nil {
			return errors.New("panic: presentation not recorded")
		}
		p = *pr
		actor := by.audit()
		if err := audit.Append(ctx, tx, audit.Event{Schema: KeyPresented, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"purpose": purpose, "subject_id": subject.String()},
			Data:   map[string]any{"accepted": true, "presented": len(p.Presented), "threshold": cur.Threshold, "generation": cur.Generation}}); err != nil {
			return err
		}
		if len(p.Presented) < cur.Threshold {
			return nil
		}
		p.Done = true
		names := make([]string, len(p.Presented))
		for i, h := range p.Presented {
			names[i] = h.Username
		}
		if purpose == PurposeLift {
			return s.liftInstallation(ctx, tx, full, "quorum", reason, by, names)
		}
		prop := cur.Proposal
		ids := make([]uuid.UUID, len(prop.Holders))
		strs := make([]string, len(prop.Holders))
		for i, h := range prop.Holders {
			ids[i], strs[i] = h.User, h.User.String()
		}
		// The holders may have changed since the proposal: check again.
		if err := checkHolders(ctx, tx, ids, prop.Threshold); err != nil {
			return err
		}
		if err := s.newGeneration(ctx, tx, cur.Generation+1, ids, prop.Threshold, prop.ProposedBy); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE panic_proposals SET closed_at = $2, outcome = 'applied' WHERE id = $1", prop.ID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM panic_presentations WHERE purpose = 'rekey'"); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: QuorumChanged, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"proposal_id": prop.ID.String()},
			Data: map[string]any{"generation": cur.Generation + 1, "threshold": prop.Threshold, "holders": strs,
				"approved_by_quorum": true, "approved_by": names}})
	})
	if refused != "" {
		actor := by.audit()
		if werr := audit.Write(ctx, s.db, audit.Event{Schema: KeyPresented, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Failure,
			Target: map[string]string{"purpose": purpose},
			Data:   map[string]any{"accepted": false, "reason": refused}}); werr != nil {
			return Progress{}, werr
		}
	}
	return p, err
}
