// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Session recordings (EP-SSH-04, ADR-0023). The gateway records each
// session channel, uploads the encrypted object and reports it here; the
// control plane decrypts a recording only to replay it to a permitted
// caller, and audits every replay.

// RecordingReplayed is audited when someone replays a recording.
const RecordingReplayed = "bastionos.audit.recording.replayed/v1"

// RecordingExported is audited when a premium module reads a recording to
// make a video of it for someone (ADR-0136).
const RecordingExported = "bastionos.audit.recording.exported/v1"

// Recording statuses.
const (
	RecordingStored = "stored" // the object is in the bucket
	RecordingFailed = "failed" // the gateway could not upload it
)

var (
	// ErrNoRecording means there is no such recording.
	ErrNoRecording = errors.New("no such recording")
	// ErrRecordingUnavailable means the recording cannot be replayed: its
	// upload failed, or object storage or OpenBao is not configured.
	ErrRecordingUnavailable = errors.New("recording unavailable")
	// ErrRecordingStorage means object storage or OpenBao did not answer:
	// the replay may work later.
	ErrRecordingStorage = errors.New("recording storage unavailable")
	// ErrRecordingInvalid means a gateway's report does not describe a
	// recording of this connection.
	ErrRecordingInvalid = errors.New("invalid recording report")
	// ErrRecordingCorrupt means the stored object does not match its row:
	// replaced, altered, or of another recording.
	ErrRecordingCorrupt = errors.New("recording object does not match")
)

// RecordingObjectKey is where the recording of a channel is stored.
func RecordingObjectKey(org, connection uuid.UUID, channel int) string {
	return fmt.Sprintf("recordings/%s/%s/%d.bosrec", org, connection, channel)
}

// Recording is a recorded session channel.
type Recording struct {
	ID            uuid.UUID
	Org           uuid.UUID
	Connection    uuid.UUID
	Channel       int
	Status        string
	ObjectKey     string
	KeyCiphertext string
	Size          int64
	SHA256        string
	StartedAt     time.Time
	EndedAt       time.Time
	RecordedAt    time.Time
	// PurgedAt is when retention deleted the object (status purged).
	PurgedAt *time.Time
	// Storage holds it (ADR-0166); uuid.Nil: the installation's own.
	Storage uuid.UUID
}

// RecordingReport is what the gateway reports about one channel.
type RecordingReport struct {
	Channel       int
	Failed        bool
	KeyCiphertext string
	Size          int64
	SHA256        string
	StartedAt     time.Time
	EndedAt       time.Time
	// Storage is the storage chosen in the console the gateway sent it to
	// (ADR-0166); uuid.Nil: the installation's own.
	Storage uuid.UUID
}

var (
	keyCiphertextRE = regexp.MustCompile(`^vault:v[0-9]+:[A-Za-z0-9+/=]+$`)
	sha256RE        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ObjectGetter reads recording objects (objectstore.Store).
type ObjectGetter interface {
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

// ObjectStore is a storage of recordings (objectstore.Store).
type ObjectStore interface {
	ObjectGetter
	ObjectDeleter
	ObjectEraser
}

// Storages opens the storages chosen in the console by id (ADR-0166).
type Storages interface {
	Open(ctx context.Context, id uuid.UUID) (ObjectStore, error)
}

// errStorageUnknown: a recording is in a storage this control plane cannot
// open.
var errStorageUnknown = errors.New("the storage of the recording is not configured")

// placeID is a storage as the database names it: NULL for the
// installation's own.
func placeID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func (s *Service) getterIn(ctx context.Context, storage uuid.UUID) (ObjectGetter, error) {
	if storage == uuid.Nil {
		return s.Replayer.Objects, nil
	}
	if s.Storages == nil {
		return nil, errStorageUnknown
	}
	return s.Storages.Open(ctx, storage)
}

// KeyDecrypter decrypts recording data keys (vault.RecordingKeys).
type KeyDecrypter interface {
	DecryptKey(ctx context.Context, org, ciphertext string) ([]byte, error)
}

// AddRecording records a channel's recording reported by the gateway that
// holds the connection. Each channel is reported once.
func (s *Service) AddRecording(ctx context.Context, org, id uuid.UUID, gateway string, r RecordingReport) error {
	status := RecordingStored
	if r.Failed {
		status = RecordingFailed
	}
	switch {
	case r.Channel < 1 || r.Channel > 10000,
		len(r.KeyCiphertext) > 1024 || !keyCiphertextRE.MatchString(r.KeyCiphertext),
		r.Size < 0,
		!r.Failed && !sha256RE.MatchString(r.SHA256),
		r.Failed && r.SHA256 != "",
		r.StartedAt.IsZero() || r.EndedAt.Before(r.StartedAt):
		return ErrRecordingInvalid
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.startedAt == nil {
			return ErrState // nothing was relayed
		}
		if dbGateway(gateway) && c.protocol != ProtocolKubernetes {
			// The database gateway records only the streams of
			// Kubernetes (ADR-0084).
			return ErrState
		}
		_, err = tx.Exec(ctx, `INSERT INTO recordings (id, org_id, connection_id, channel, status, object_key, key_ciphertext,
			size_bytes, sha256, started_at, ended_at, recorded_at, storage_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			uuid.Must(uuid.NewV7()), org, id, r.Channel, status, RecordingObjectKey(org, id, r.Channel), r.KeyCiphertext,
			r.Size, r.SHA256, r.StartedAt, r.EndedAt, s.now(), placeID(r.Storage))
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return ErrState // already reported
		}
		if errors.As(err, &pe) && pe.Code == "23503" && pe.ConstraintName == "recordings_storage_id_fkey" {
			return ErrRecordingInvalid
		}
		return err
	})
	if err == nil && !r.Failed {
		s.KickTextIndex()
	}
	if errors.Is(err, ErrState) && org != uuid.Nil {
		if late, lerr := s.lateRecording(ctx, org, id, r.Channel, r.Storage); late || lerr != nil {
			return lerr
		}
	}
	return err
}

const recColumns = `id, org_id, connection_id, channel, status, object_key, key_ciphertext, size_bytes, sha256,
	started_at, ended_at, recorded_at, purged_at, coalesce(storage_id, '00000000-0000-0000-0000-000000000000') FROM recordings`

func scanRecording(row pgx.CollectableRow) (Recording, error) {
	var r Recording
	err := row.Scan(&r.ID, &r.Org, &r.Connection, &r.Channel, &r.Status, &r.ObjectKey, &r.KeyCiphertext, &r.Size,
		&r.SHA256, &r.StartedAt, &r.EndedAt, &r.RecordedAt, &r.PurgedAt, &r.Storage)
	return r, err
}

// Recordings returns the recordings of a connection, by channel. A
// connection of another organization has none.
func (s *Service) Recordings(ctx context.Context, org, id uuid.UUID) ([]Recording, error) {
	var out []Recording
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, "SELECT "+recColumns+" WHERE org_id = $1 AND connection_id = $2 ORDER BY channel", org, id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanRecording)
		return err
	})
	return out, err
}

// Replayer reads and decrypts recordings for replays.
type Replayer struct {
	Objects ObjectGetter
	Keys    KeyDecrypter
}

// Replay audits that viewer replays the recording of channel, then returns
// its asciicast stream. The stream fails (Read returns an error) if the
// object was altered or truncated; nothing of a damaged segment is
// returned, but the caller must not treat what came before an error as
// the whole recording.
func (s *Service) Replay(ctx context.Context, org, id uuid.UUID, channel int, viewer iam.User) (io.ReadCloser, Recording, error) {
	return s.readRecording(ctx, org, id, channel, viewer, RecordingReplayed, nil)
}

// ExportRecording is Replay for a premium module that makes a video of
// the recording for viewer (ADR-0136): audited as an export, naming the
// module and its export.
func (s *Service) ExportRecording(ctx context.Context, org, id uuid.UUID, channel int, viewer iam.User, module string,
	export uuid.UUID) (io.ReadCloser, Recording, error) {
	return s.readRecording(ctx, org, id, channel, viewer, RecordingExported, map[string]any{"module": module,
		"recording_export_id": export.String()})
}

// readRecording audits event, then opens the recording of channel.
func (s *Service) readRecording(ctx context.Context, org, id uuid.UUID, channel int, viewer iam.User, event string,
	extra map[string]any) (io.ReadCloser, Recording, error) {
	var rec Recording
	if s.Replayer == nil || s.Replayer.Objects == nil || s.Replayer.Keys == nil {
		return nil, rec, ErrRecordingUnavailable
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+recColumns+" WHERE org_id = $1 AND connection_id = $2 AND channel = $3", org, id, channel)
		if err != nil {
			return err
		}
		rec, err = pgx.CollectExactlyOneRow(rows, scanRecording)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRecording
		}
		if err != nil {
			return err
		}
		if rec.Status != RecordingStored {
			return ErrRecordingUnavailable
		}
		var c conn
		if err := tx.QueryRow(ctx, "SELECT user_id, asset_id, account_id, protocol FROM connections WHERE org_id = $1 AND id = $2",
			org, id).Scan(&c.user, &c.asset, &c.account, &c.protocol); err != nil {
			return err
		}
		// Audited before anything is read: a replay that fails half-way
		// is still a replay attempt.
		data := map[string]any{"channel": channel, "recording_id": rec.ID.String()}
		for k, v := range extra {
			data[k] = v
		}
		ev := s.sessionEvent(ctx, tx, event, org, id, c, audit.Success, data)
		ev.Data["user_id"] = c.user.String()
		if ev.Actor.Display != "" {
			ev.Data["username"] = ev.Actor.Display
		}
		actor := audit.UserActor(viewer.ID, viewer.Username)
		ev.Actor = &actor
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, rec, err
	}
	stream, err := s.openRecording(ctx, rec)
	return stream, rec, err
}

// openRecording reads and decrypts the stored object of rec, checked
// against its row.
func (s *Service) openRecording(ctx context.Context, rec Recording) (io.ReadCloser, error) {
	org, id, channel := rec.Org, rec.Connection, rec.Channel
	body, size, err := s.getObject(ctx, rec)
	if errors.Is(err, objectstore.ErrNotFound) {
		return nil, ErrRecordingCorrupt
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRecordingStorage, err)
	}
	fail := func(err error) (io.ReadCloser, error) {
		_ = body.Close()
		return nil, err
	}
	if size >= 0 && size != rec.Size {
		return fail(ErrRecordingCorrupt)
	}
	sealed, err := recording.Parse(body)
	if err != nil {
		return fail(ErrRecordingCorrupt)
	}
	m := sealed.Meta
	if m.Org != org.String() || m.Connection != id.String() || m.Channel != channel || m.KeyCiphertext != rec.KeyCiphertext {
		return fail(ErrRecordingCorrupt)
	}
	key, err := s.Replayer.Keys.DecryptKey(ctx, org.String(), rec.KeyCiphertext)
	if err != nil {
		return fail(fmt.Errorf("%w: %w", ErrRecordingStorage, err))
	}
	plain, err := sealed.Open(key)
	clear(key)
	if err != nil {
		return fail(ErrRecordingCorrupt)
	}
	return &replayStream{r: plain, c: body}, nil
}

// getObject opens the object of rec where it is. A recording moved since
// rec was read (ADR-0166) is looked for once where it went.
func (s *Service) getObject(ctx context.Context, rec Recording) (io.ReadCloser, int64, error) {
	open := func(storage uuid.UUID) (io.ReadCloser, int64, error) {
		o, err := s.getterIn(ctx, storage)
		if err != nil {
			return nil, 0, err
		}
		return o.Get(ctx, rec.ObjectKey)
	}
	body, size, err := open(rec.Storage)
	if !errors.Is(err, objectstore.ErrNotFound) {
		return body, size, err
	}
	var now uuid.UUID
	if qerr := s.db.InOrg(ctx, rec.Org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT coalesce(storage_id, $3) FROM recordings WHERE org_id = $1 AND id = $2", rec.Org, rec.ID, uuid.Nil).Scan(&now)
	}); qerr != nil || now == rec.Storage {
		return nil, 0, err
	}
	return open(now)
}

type replayStream struct {
	r io.Reader
	c io.Closer
}

func (s *replayStream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("%w: %w", ErrRecordingCorrupt, err)
	}
	return n, err
}

func (s *replayStream) Close() error { return s.c.Close() }

// dbGateway reports whether gateway, a SPIFFE ID, is a database gateway.
func dbGateway(gateway string) bool {
	u, err := url.Parse(gateway)
	return err == nil && (u.Path == "/"+mtls.DBGateway || strings.HasPrefix(u.Path, "/"+mtls.DBGateway+"/"))
}
