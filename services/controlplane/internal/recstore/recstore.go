// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package recstore is the storage of session recordings chosen in the
// console (ADR-0166): the installation's own (BASTION_S3_*) or an S3
// bucket an administrator gives. It keeps the bucket's settings with its
// secret sealed, tells the gateways where to send each recording, opens
// the storages used before for what they still hold, and moves recordings
// from one to the other.
package recstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Changed is the audit schema of a change of the storage.
const Changed = "bastionos.audit.installation.recording_storage_changed/v1"

// Errors.
var (
	// ErrInvalid is a value out of bounds.
	ErrInvalid = errors.New("recstore: invalid settings")
	// ErrSecretRequired: the secret key was typed for another service or
	// another access key.
	ErrSecretRequired = errors.New("recstore: the secret key must be typed again")
	// ErrUnavailable: the secret cannot be sealed or opened.
	ErrUnavailable = errors.New("recstore: the secret sealer is unavailable")
	// ErrNoRecording: this installation records nothing (no storage of its
	// own, no OpenBao), so there is nothing to choose.
	ErrNoRecording = errors.New("recstore: recordings are not enabled")
	// ErrMoving: a move is already running.
	ErrMoving = errors.New("recstore: recordings are being moved")
	// ErrNothingToMove: every recording is in the chosen storage.
	ErrNothingToMove = errors.New("recstore: nothing to move")
)

// TestError is what the bucket answered to the test.
type TestError struct{ Err error }

func (e *TestError) Error() string { return objectstore.Explain(e.Err) }
func (e *TestError) Unwrap() error { return e.Err }

// Sealer encrypts the secret key: the sealer of the TOTP seeds.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext []byte) (string, error)
	Decrypt(ctx context.Context, ciphertext string) ([]byte, error)
}

// Bucket is an S3 bucket as the console shows it.
type Bucket struct {
	Endpoint  string // empty: AWS S3 of Region
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool
	CAPEM     string
	AccessKey string
}

// place is a stored bucket.
type place struct {
	Bucket
	id         uuid.UUID
	ciphertext string
	canDelete  bool
	revision   int64
}

// Settings are the storage of recordings.
type Settings struct {
	// Chosen is the bucket given in the console; nil: the installation's
	// own storage.
	Chosen *Bucket
	// CanDelete is false when the bucket refused to delete the test object.
	CanDelete     bool
	UpdatedAt     *time.Time
	UpdatedByName string
	// Elsewhere: stored recordings that are not in the chosen storage.
	Elsewhere, ElsewhereBytes int64
	// Left: moved recordings whose former copy could not be deleted yet.
	Left int64
	Move Move
}

// Move states.
const (
	MoveIdle    = "idle"
	MoveRunning = "running"
	MoveDone    = "done"
	MoveStopped = "stopped"
	MoveFailed  = "failed"
)

// Move is the last move of recordings, or the one running.
type Move struct {
	State   string
	Started *time.Time
	Ended   *time.Time
	Moved   int64
	Failed  int64
	Error   string
}

// Update chooses the storage: nil Bucket goes back to the installation's
// own. A nil Secret keeps the stored one, for the same service and access
// key only.
type Update struct {
	Bucket *Bucket
	Secret *string
}

const (
	sealPrefix = "bastionos-recording-storage:"
	maxPEM     = 64 << 10
	maxSecret  = 512
)

// Service keeps the storage of recordings.
type Service struct {
	db   *store.DB
	seal Sealer
	own  *objectstore.Store
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	log  *slog.Logger
	now  func() time.Time
	// instance names this control plane in the lease of a move.
	instance string
	kick     chan struct{}
	// Ready reports whether recordings can be replayed (OpenBao): without
	// it nothing is recorded.
	Ready func() bool

	mu   sync.Mutex
	open map[uuid.UUID]opened
}

type opened struct {
	revision int64
	store    *objectstore.Store
}

// New returns a Service. own is the installation's own storage, nil
// without one; seal may be nil: no bucket can then be chosen.
func New(db *store.DB, seal Sealer, own *objectstore.Store, dial func(ctx context.Context, network, addr string) (net.Conn, error), log *slog.Logger) *Service {
	inst, _ := os.Hostname()
	return &Service{db: db, seal: seal, own: own, dial: dial, log: log, now: func() time.Time { return time.Now().UTC() },
		instance: inst + "/" + uuid.NewString()[:8], kick: make(chan struct{}, 1), open: map[uuid.UUID]opened{}}
}

// Enabled reports whether this installation records sessions.
func (s *Service) Enabled() bool { return s.own != nil && (s.Ready == nil || s.Ready()) }

func text(v string, maxLen int) bool {
	return len(v) <= maxLen && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// normalize checks b and puts it in the form it is stored in.
func (b *Bucket) normalize() error {
	b.Endpoint = strings.TrimRight(strings.TrimSpace(b.Endpoint), "/")
	b.Region = strings.TrimSpace(b.Region)
	b.Bucket = strings.TrimSpace(b.Bucket)
	b.Prefix = strings.Trim(strings.TrimSpace(b.Prefix), "/")
	b.AccessKey = strings.TrimSpace(b.AccessKey)
	b.CAPEM = strings.TrimSpace(b.CAPEM)
	if b.Region == "" {
		b.Region = "us-east-1"
	}
	if b.Endpoint != "" {
		u, err := url.Parse(b.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || !text(b.Endpoint, 512) {
			return ErrInvalid
		}
		u.Host = strings.ToLower(u.Host)
		b.Endpoint = u.Scheme + "://" + strings.TrimSuffix(u.Host, ":443")
	}
	switch {
	case !objectstore.ValidBucket(b.Bucket),
		!text(b.Region, 64) || strings.ContainsAny(b.Region, " /"),
		!text(b.Prefix, 256) || strings.Contains(b.Prefix, "//") || strings.Contains("/"+b.Prefix+"/", "/../") || strings.Contains("/"+b.Prefix+"/", "/./"),
		b.AccessKey == "" || !text(b.AccessKey, 256),
		b.CAPEM != "" && (len(b.CAPEM) > maxPEM || !objectstore.ValidPEM(b.CAPEM)):
		return ErrInvalid
	}
	return nil
}

func (b Bucket) config(secret string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *objectstore.Config {
	return &objectstore.Config{Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix, PathStyle: b.PathStyle,
		CAPEM: b.CAPEM, AccessKey: b.AccessKey, SecretKey: secret, Dial: dial}
}

const placeColumns = `s.id, s.endpoint, s.region, s.bucket, s.prefix, s.path_style, s.ca_pem, s.access_key, s.secret_ciphertext,
	s.can_delete, s.revision FROM recording_storages s`

func scanPlace(row pgx.CollectableRow) (place, error) {
	var p place
	err := row.Scan(&p.id, &p.Endpoint, &p.Region, &p.Bucket.Bucket, &p.Prefix, &p.PathStyle, &p.CAPEM, &p.AccessKey, &p.ciphertext,
		&p.canDelete, &p.revision)
	return p, err
}

func one(ctx context.Context, tx pgx.Tx, where string, args ...any) (*place, error) {
	rows, err := tx.Query(ctx, "SELECT "+placeColumns+" WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, scanPlace)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// active is the storage of new recordings, nil for the installation's own.
func active(ctx context.Context, tx pgx.Tx) (*place, error) {
	return one(ctx, tx, "s.id = (SELECT active FROM recording_storage_settings)")
}

// Settings returns the storage and what is kept elsewhere.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	out := Settings{CanDelete: true}
	var at uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		p, err := active(ctx, tx)
		if err != nil {
			return err
		}
		if p != nil {
			out.Chosen, out.CanDelete, at = &p.Bucket, p.canDelete, p.id
		}
		var by *string
		m := &out.Move
		if err := tx.QueryRow(ctx, `SELECT c.updated_at, u.username, c.move_state, c.move_started, c.move_ended, c.moved, c.move_failed, c.move_error
			FROM recording_storage_settings c LEFT JOIN users u ON u.id = c.updated_by`).
			Scan(&out.UpdatedAt, &by, &m.State, &m.Started, &m.Ended, &m.Moved, &m.Failed, &m.Error); err != nil {
			return err
		}
		if by != nil {
			out.UpdatedByName = *by
		}
		return nil
	}); err != nil {
		return out, err
	}
	orgs, err := s.organizations(ctx)
	if err != nil {
		return out, err
	}
	for _, org := range orgs {
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			var n, size, left int64
			err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE coalesce(storage_id, $3) <> $2),
				coalesce(sum(size_bytes) FILTER (WHERE coalesce(storage_id, $3) <> $2), 0)::bigint, count(*) FILTER (WHERE copy_left)
				FROM recordings WHERE org_id = $1 AND status = 'stored'`, org, at, uuid.Nil).Scan(&n, &size, &left)
			out.Elsewhere, out.ElsewhereBytes, out.Left = out.Elsewhere+n, out.ElsewhereBytes+size, out.Left+left
			return err
		}); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (s *Service) organizations(ctx context.Context) ([]uuid.UUID, error) {
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return orgs, err
}

// secret is the secret key to use with b: the one given, or the one kept
// for the same service and access key.
func (s *Service) secret(ctx context.Context, b Bucket, given *string) (plain, sealed string, err error) {
	if s.seal == nil {
		return "", "", ErrUnavailable
	}
	if given != nil && *given != "" {
		v := strings.TrimSpace(*given)
		if v == "" || !text(v, maxSecret) {
			return "", "", ErrInvalid
		}
		c, err := s.seal.Encrypt(ctx, []byte(sealPrefix+v))
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return v, c, nil
	}
	var kept *place
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		kept, err = one(ctx, tx, `s.endpoint = $1 AND s.access_key = $2
			ORDER BY s.id = (SELECT active FROM recording_storage_settings) DESC NULLS LAST, s.bucket = $3 AND s.prefix = $4 DESC, s.created_at DESC LIMIT 1`,
			b.Endpoint, b.AccessKey, b.Bucket, b.Prefix)
		return err
	}); err != nil {
		return "", "", err
	}
	if kept == nil {
		return "", "", ErrSecretRequired
	}
	plain, err = s.unseal(ctx, *kept)
	return plain, kept.ciphertext, err
}

func (s *Service) unseal(ctx context.Context, p place) (string, error) {
	if s.seal == nil {
		return "", ErrUnavailable
	}
	v, err := s.seal.Decrypt(ctx, p.ciphertext)
	if err != nil || !bytes.HasPrefix(v, []byte(sealPrefix)) {
		return "", fmt.Errorf("%w: the secret key does not open", ErrUnavailable)
	}
	return string(v[len(sealPrefix):]), nil
}

// probe writes, reads back and deletes an object. It reports whether the
// bucket let it be deleted; a *TestError tells what it refused otherwise.
func (s *Service) probe(ctx context.Context, b Bucket, secret string) (canDelete bool, err error) {
	st, err := objectstore.New(b.config(secret, s.dial))
	if err != nil {
		return false, &TestError{err}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = st.Probe(ctx)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, objectstore.ErrKept):
		return false, nil
	}
	return false, &TestError{err}
}

// Test tries b without choosing it. It reports whether the bucket lets its
// objects be deleted.
func (s *Service) Test(ctx context.Context, u Update) (canDelete bool, err error) {
	if u.Bucket == nil {
		return false, ErrInvalid
	}
	b := *u.Bucket
	if err := b.normalize(); err != nil {
		return false, err
	}
	secret, _, err := s.secret(ctx, b, u.Secret)
	if err != nil {
		return false, err
	}
	return s.probe(ctx, b, secret)
}

// Set chooses the storage of new recordings, once the bucket passed the
// test. The change is audited with the bucket's name, never its keys.
func (s *Service) Set(ctx context.Context, u Update, by iam.User) (Settings, error) {
	if !s.Enabled() {
		return Settings{}, ErrNoRecording
	}
	var b Bucket
	var sealed string
	canDelete := true
	if u.Bucket != nil {
		b = *u.Bucket
		if err := b.normalize(); err != nil {
			return Settings{}, err
		}
		secret, c, err := s.secret(ctx, b, u.Secret)
		if err != nil {
			return Settings{}, err
		}
		if canDelete, err = s.probe(ctx, b, secret); err != nil {
			return Settings{}, err
		}
		sealed = c
	}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM recording_storage_settings FOR UPDATE"); err != nil {
			return err
		}
		prev, err := active(ctx, tx)
		if err != nil {
			return err
		}
		var id *uuid.UUID
		data := map[string]any{"storage": "installation"}
		if u.Bucket == nil {
			if prev == nil {
				return nil
			}
		} else {
			if prev != nil && prev.Bucket == b && prev.ciphertext == sealed && prev.canDelete == canDelete {
				return nil
			}
			// A place used before keeps its id: its recordings are there.
			var v uuid.UUID
			if err := tx.QueryRow(ctx, `INSERT INTO recording_storages AS s (id, endpoint, region, bucket, prefix, path_style, ca_pem, access_key,
				secret_ciphertext, can_delete) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
				ON CONFLICT (endpoint, bucket, prefix) DO UPDATE SET region = excluded.region, path_style = excluded.path_style,
				ca_pem = excluded.ca_pem, access_key = excluded.access_key, secret_ciphertext = excluded.secret_ciphertext,
				can_delete = excluded.can_delete, revision = s.revision + 1 RETURNING s.id`,
				uuid.Must(uuid.NewV7()), b.Endpoint, b.Region, b.Bucket, b.Prefix, b.PathStyle, b.CAPEM, b.AccessKey, sealed, canDelete).Scan(&v); err != nil {
				return err
			}
			id = &v
			data = map[string]any{"storage": "s3", "endpoint": b.Endpoint, "region": b.Region, "bucket": b.Bucket, "prefix": b.Prefix, "access_key": b.AccessKey}
		}
		if _, err := tx.Exec(ctx, "UPDATE recording_storage_settings SET active = $1, updated_by = $2, updated_at = $3", id, by.ID, s.now()); err != nil {
			return err
		}
		actor := audit.UserActor(by.ID, by.Username)
		return audit.Append(ctx, tx, audit.Event{Schema: Changed, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"resource": "recording_storage"}, Data: data})
	})
	if err != nil {
		return Settings{}, err
	}
	return s.Settings(ctx)
}

// Location is where a gateway sends a recording now, with the bucket's
// keys.
func (s *Service) Location(ctx context.Context) (recstorage.Location, error) {
	var p *place
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		p, err = active(ctx, tx)
		return err
	}); err != nil || p == nil {
		return recstorage.Location{}, err
	}
	secret, err := s.unseal(ctx, *p)
	if err != nil {
		return recstorage.Location{}, err
	}
	return recstorage.Location{ID: p.id.String(), Revision: p.revision, Endpoint: p.Endpoint, Region: p.Region, Bucket: p.Bucket.Bucket, Prefix: p.Prefix,
		PathStyle: p.PathStyle, CAPEM: p.CAPEM, AccessKey: p.AccessKey, SecretKey: secret}, nil
}

// Open implements connect.Storages.
func (s *Service) Open(ctx context.Context, id uuid.UUID) (connect.ObjectStore, error) {
	return s.storeOf(ctx, id)
}

// storeOf opens a storage; uuid.Nil is the installation's own.
func (s *Service) storeOf(ctx context.Context, id uuid.UUID) (*objectstore.Store, error) {
	if id == uuid.Nil {
		if s.own == nil {
			return nil, ErrNoRecording
		}
		return s.own, nil
	}
	var p *place
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		p, err = one(ctx, tx, "s.id = $1", id)
		return err
	}); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("no storage %s", id)
	}
	s.mu.Lock()
	o, ok := s.open[id]
	s.mu.Unlock()
	if ok && o.revision == p.revision {
		return o.store, nil
	}
	secret, err := s.unseal(ctx, *p)
	if err != nil {
		return nil, err
	}
	st, err := objectstore.New(p.config(secret, s.dial))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.open[id] = opened{p.revision, st}
	s.mu.Unlock()
	return st, nil
}

// Check is the health check of the chosen storage; nil with the
// installation's own, which has its own check.
func (s *Service) Check(ctx context.Context) error {
	var id *uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT active FROM recording_storage_settings").Scan(&id)
	}); err != nil {
		return errors.New("not readable")
	}
	if id == nil {
		return nil
	}
	st, err := s.storeOf(ctx, *id)
	if err == nil {
		err = st.Check(ctx)
	}
	if err != nil {
		return errors.New("bucket unreachable")
	}
	return nil
}
