// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Checkpoints (EP-AUD-04, ADR-0054): at a regular interval, the hash of
// each organization's latest event is signed with an Ed25519 key that
// stays in OpenBao. Someone who can write to the database can rewrite a
// whole chain, but not sign it again: a rewritten chain no longer matches
// its signed checkpoints, and a truncated one lacks the events they sign.

// CheckpointSchema heads every signed checkpoint message.
const CheckpointSchema = "bastionos.audit.checkpoint/v1"

// DefaultCheckpointEvery is how often checkpoints are signed by default.
const DefaultCheckpointEvery = time.Minute

// Heartbeat is how often an organization's head is signed again when it
// has no new event: a recent checkpoint shows that signing goes on, so
// removing the latest events together with their checkpoints is seen
// after at most this long.
const Heartbeat = time.Hour

// Signer signs checkpoint messages; vault.CheckpointSigner implements it.
type Signer interface {
	Sign(ctx context.Context, msg []byte) (sig []byte, keyVersion int, err error)
}

// Anchors keep, outside the database, the sequence number and hash of
// each organization's latest signed event; vault.CheckpointAnchors
// implements it. Without them, someone who removes the latest events and
// their checkpoints would have the remaining head signed again. They also
// keep the first event retention kept (ADR-0063), so that removing more
// of the oldest events shows.
type Anchors interface {
	Get(ctx context.Context, org uuid.UUID) (seq int64, hash []byte, ok bool, err error)
	Put(ctx context.Context, org uuid.UUID, seq int64, hash []byte) error
	// Retained is the first event retention kept, 0 when none was purged.
	Retained(ctx context.Context, org uuid.UUID) (int64, error)
	// Retain records first as the first event kept; it never decreases.
	Retain(ctx context.Context, org uuid.UUID, first int64) error
}

// Keys are the public keys of the checkpoint signing key, by version.
type Keys map[int]ed25519.PublicKey

// KeySource returns the current public keys; vault.CheckpointSigner
// implements it.
type KeySource interface {
	PublicKeys(ctx context.Context) (map[int]ed25519.PublicKey, error)
}

// Checkpoint is a signed checkpoint.
type Checkpoint struct {
	Org        uuid.UUID
	Seq        int64
	Hash       []byte
	SignedAt   time.Time
	KeyVersion int
	Signature  []byte
}

// CheckpointMessage is the exact text signed for a checkpoint.
func CheckpointMessage(org uuid.UUID, seq int64, hash []byte, signedAt time.Time) []byte {
	return fmt.Appendf(nil, "%s\norg: %s\nseq: %d\nhash: %s\nsigned_at: %s\n",
		CheckpointSchema, org, seq, hashString(hash), signedAt.UTC().Format(time.RFC3339Nano))
}

// Valid reports whether the checkpoint's signature verifies with keys.
func (c Checkpoint) Valid(keys Keys) bool {
	pub, ok := keys[c.KeyVersion]
	return ok && ed25519.Verify(pub, CheckpointMessage(c.Org, c.Seq, c.Hash, c.SignedAt), c.Signature)
}

// Checkpointer signs checkpoints in the background.
type Checkpointer struct {
	db      *store.DB
	Signer  Signer
	Anchors Anchors // nil: no rollback check (tests)
	Every   time.Duration
	Log     func(ctx context.Context, msg string, args ...any)
	// Tasks records the passes (ADR-0128).
	Tasks *tasks.Recorder
	now   func() time.Time
}

// NewCheckpointer returns a checkpointer signing with s every
// DefaultCheckpointEvery, against the anchors a.
func NewCheckpointer(db *store.DB, s Signer, a Anchors) *Checkpointer {
	return &Checkpointer{db: db, Signer: s, Anchors: a, Every: DefaultCheckpointEvery, now: time.Now}
}

// Run signs checkpoints until ctx ends.
func (c *Checkpointer) Run(ctx context.Context) {
	t := time.NewTicker(c.Every)
	defer t.Stop()
	for {
		started := time.Now()
		n, err := c.Pass(ctx)
		c.Tasks.Done(ctx, tasks.AuditCheckpoints, started, n, err)
		if err != nil && ctx.Err() == nil && c.Log != nil {
			c.Log(ctx, "signing audit checkpoints failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Pass signs a checkpoint for every organization with events after its
// last checkpoint, or whose last checkpoint is older than Heartbeat, and
// returns how many it signed. Replicas may both sign the same head: both
// checkpoints are valid.
func (c *Checkpointer) Pass(ctx context.Context) (int, error) {
	var orgs []uuid.UUID
	err := c.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	var failure error
	for _, org := range orgs {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		signed, err := c.sign(ctx, org)
		if errors.Is(err, ErrBroken) {
			// One organization's broken chain does not stop the others.
			if c.Log != nil {
				c.Log(ctx, "audit chain no longer holds its anchor: not signed", "org", org.String(), "error", err.Error())
			}
			failure = cmp.Or(failure, err)
			continue
		}
		if err != nil {
			return n, err
		}
		if signed {
			n++
		}
	}
	return n, failure
}

// sign signs org's head when it is due.
func (c *Checkpointer) sign(ctx context.Context, org uuid.UUID) (bool, error) {
	// Tables are tenant-scoped: each organization is read in its scope.
	var seq int64
	var hash []byte
	err := c.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT e.seq, e.hash FROM
			(SELECT seq, hash FROM audit_events WHERE org_id = $1 ORDER BY seq DESC LIMIT 1) e
			LEFT JOIN LATERAL (SELECT seq, signed_at FROM audit_checkpoints WHERE org_id = $1
				ORDER BY seq DESC, signed_at DESC LIMIT 1) k ON true
			WHERE k.seq IS NULL OR e.seq > k.seq OR k.signed_at < $2`, org, c.now().Add(-Heartbeat)).Scan(&seq, &hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || seq == 0 {
		return false, err
	}
	var anchor *Anchor
	if c.Anchors != nil {
		aseq, ahash, ok, err := c.Anchors.Get(ctx, org)
		if err != nil {
			return false, err
		}
		if ok {
			anchor = &Anchor{Seq: aseq, Hash: ahash}
			if err := checkAnchor(ctx, c.db, org, *anchor); err != nil {
				return false, err
			}
		}
	}
	// PostgreSQL keeps microseconds: sign the time as it is stored.
	at := c.now().UTC().Truncate(time.Microsecond)
	sig, version, err := c.Signer.Sign(ctx, CheckpointMessage(org, seq, hash, at))
	if err != nil {
		return false, err
	}
	// Under the chain's lock, and only while the signed event is still
	// stored: a retention purge (ADR-0063) may have removed it meanwhile.
	stored := false
	err = c.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "bastionos:audit:"+org.String()); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO audit_checkpoints (org_id, seq, hash, signed_at, key_version, signature)
			SELECT $1, $2, $3, $4, $5, $6 WHERE EXISTS
				(SELECT FROM audit_events WHERE org_id = $1 AND seq = $2 AND hash = $3)
			ON CONFLICT DO NOTHING`, org, seq, hash, at, version, sig)
		stored = err == nil && tag.RowsAffected() == 1
		return err
	})
	if err != nil || !stored {
		return false, err
	}
	if c.Anchors != nil && (anchor == nil || seq > anchor.Seq) {
		if err := c.Anchors.Put(ctx, org, seq, hash); err != nil {
			return true, err
		}
	}
	return true, nil
}

// Anchor is the latest signed event of an organization, and the first
// event retention kept (0: none purged), as kept outside the database.
type Anchor struct {
	Seq      int64
	Hash     []byte
	Retained int64
}

// LoadAnchor reads org's anchor from a; nil when it has none.
func LoadAnchor(ctx context.Context, a Anchors, org uuid.UUID) (*Anchor, error) {
	seq, hash, ok, err := a.Get(ctx, org)
	if err != nil {
		return nil, err
	}
	retained, err := a.Retained(ctx, org)
	if err != nil {
		return nil, err
	}
	if !ok && retained == 0 {
		return nil, nil
	}
	return &Anchor{Seq: seq, Hash: hash, Retained: retained}, nil
}

// checkAnchor fails with ErrBroken when org's chain no longer holds the
// event of a with its hash: it was rolled back or rewritten.
func checkAnchor(ctx context.Context, db *store.DB, org uuid.UUID, a Anchor) error {
	if a.Seq == 0 {
		return nil // only a retention mark
	}
	var h []byte
	err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT hash FROM audit_events WHERE org_id = $1 AND seq = $2", org, a.Seq).Scan(&h)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	switch {
	case err != nil:
		return err
	case h == nil:
		return fmt.Errorf("%w: event %d, the latest signed, is missing", ErrBroken, a.Seq)
	case !bytes.Equal(h, a.Hash):
		return fmt.Errorf("%w: event %d differs from the latest signed", ErrBroken, a.Seq)
	}
	return nil
}

// Integrity is the result of verifying an organization's chain and its
// checkpoints.
type Integrity struct {
	First          int64       // first event kept: 1, or later after retention (ADR-0063)
	Events         int64       // events checked, from the first
	Checkpoints    int64       // valid checkpoints
	LastCheckpoint *Checkpoint // the latest one, nil when none
	Unsigned       int64       // events after the latest checkpoint
	UnsignedSince  *time.Time  // time of the first of them
}

// VerifyIntegrity verifies org's chain (Verify), that it still holds the
// anchor kept outside the database when one is given, then every
// checkpoint of the chain: its signature with keys, and that it signs the
// stored event of its sequence number. It fails with ErrBroken when the
// chain was rewritten or truncated after a checkpoint or its anchor, or a
// checkpoint is forged. A chain whose oldest events were purged by
// retention (ADR-0063) is verified from its first event kept, which a
// valid checkpoint must sign; with an anchor, that event must not be past
// the first event retention kept.
func VerifyIntegrity(ctx context.Context, db *store.DB, org uuid.UUID, keys Keys, anchor *Anchor) (Integrity, error) {
	var out Integrity
	first, n, err := verifyChain(ctx, db, org)
	out.First = first
	if n > 0 {
		out.Events = n - first + 1
	}
	if err != nil {
		return out, err
	}
	if first > 1 && anchor != nil && first > max(anchor.Retained, 1) {
		return out, fmt.Errorf("%w: events before %d are missing, retention kept them from %d", ErrBroken, first, max(anchor.Retained, 1))
	}
	if anchor != nil {
		if err := checkAnchor(ctx, db, org, *anchor); err != nil {
			return out, err
		}
	}
	err = db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT k.seq, k.hash, k.signed_at, k.key_version, k.signature, e.hash
			FROM audit_checkpoints k LEFT JOIN audit_events e ON e.org_id = k.org_id AND e.seq = k.seq
			WHERE k.org_id = $1 ORDER BY k.seq, k.signed_at`, org)
		if err != nil {
			return err
		}
		defer rows.Close()
		anchored := first <= 1
		for rows.Next() {
			cp := Checkpoint{Org: org}
			var stored []byte
			if err := rows.Scan(&cp.Seq, &cp.Hash, &cp.SignedAt, &cp.KeyVersion, &cp.Signature, &stored); err != nil {
				return err
			}
			switch {
			case !cp.Valid(keys):
				return fmt.Errorf("%w: checkpoint %d is not signed by the audit key", ErrBroken, cp.Seq)
			case stored == nil:
				return fmt.Errorf("%w: event %d, signed by a checkpoint, is missing", ErrBroken, cp.Seq)
			case !bytes.Equal(stored, cp.Hash):
				return fmt.Errorf("%w: event %d differs from its signed checkpoint", ErrBroken, cp.Seq)
			case cp.Seq > n:
				continue // appended after the chain was walked
			}
			anchored = anchored || cp.Seq == first
			out.Checkpoints++
			last := cp
			out.LastCheckpoint = &last
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if !anchored {
			return fmt.Errorf("%w: events before %d are missing and no checkpoint signs event %d", ErrBroken, first, first)
		}
		from := max(first-1, 0)
		if out.LastCheckpoint != nil {
			from = out.LastCheckpoint.Seq
		}
		out.Unsigned = n - from
		if out.Unsigned > 0 {
			var t time.Time
			if err := tx.QueryRow(ctx, "SELECT time FROM audit_events WHERE org_id = $1 AND seq = $2", org, from+1).Scan(&t); err != nil {
				return err
			}
			out.UnsignedSince = &t
		}
		return nil
	})
	return out, err
}

// Integrity statuses.
const (
	IntegrityOK       = "ok"       // chain intact, signed up to recent events
	IntegrityStale    = "stale"    // chain intact, but events stay unsigned too long
	IntegrityUnsigned = "unsigned" // chain intact, no signing key configured
	IntegrityBroken   = "broken"   // chain or checkpoints do not verify
)

// Status sums up i: events unsigned for longer than three intervals, or
// a latest checkpoint older than Heartbeat and three intervals (signing
// stopped, or checkpoints were removed), make it stale.
func (i Integrity) Status(now time.Time, every time.Duration) string {
	grace := 3*every + time.Minute
	switch {
	case i.UnsignedSince != nil && now.Sub(*i.UnsignedSince) > grace:
		return IntegrityStale
	case i.LastCheckpoint != nil && now.Sub(i.LastCheckpoint.SignedAt) > Heartbeat+grace:
		return IntegrityStale
	}
	return IntegrityOK
}

// EncodeKeys writes keys as the JSON object {"<version>": "<base64>"}
// that ParseKeys reads, to keep outside the installation.
func EncodeKeys(keys Keys) ([]byte, error) {
	m := make(map[string]string, len(keys))
	for v, k := range keys {
		m[strconv.Itoa(v)] = base64.StdEncoding.EncodeToString(k)
	}
	return json.MarshalIndent(m, "", "  ")
}

// ParseKeys reads EncodeKeys's output.
func ParseKeys(b []byte) (Keys, error) {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("audit keys: not a JSON object of base64 keys")
	}
	out := make(Keys, len(m))
	for v, s := range m {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("audit keys: version %q", v)
		}
		k, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("audit keys: key of version %d", n)
		}
		out[n] = k
	}
	if len(out) == 0 {
		return nil, errors.New("audit keys: none")
	}
	return out, nil
}

// Fingerprint is a short identifier of a public key, to compare by eye.
func Fingerprint(k ed25519.PublicKey) string {
	return hex.EncodeToString(k[:8])
}

// Integrity is VerifyIntegrity on the store's database.
func (s *Store) Integrity(ctx context.Context, org uuid.UUID, keys Keys, anchor *Anchor) (Integrity, error) {
	return VerifyIntegrity(ctx, s.db, org, keys, anchor)
}
