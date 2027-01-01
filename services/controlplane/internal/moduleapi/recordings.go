// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

/*
 * Recordings for video exports (ADR-0136). Compliance Center reads a
 * recording only for a member: the core checks, on every call, that
 * the member is in the organization, active, holds recordings:export and
 * oversees the connection's user (ADR-0069). The module never reads a
 * recording on its own account, and every reading is audited as an
 * export, before anything is sent.
 */

// RecordingExporter opens recordings for export (connect.Service).
type RecordingExporter interface {
	Recordings(ctx context.Context, org, id uuid.UUID) ([]connect.Recording, error)
	ExportRecording(ctx context.Context, org, id uuid.UUID, channel int, viewer iam.User, module string,
		export uuid.UUID) (io.ReadCloser, connect.Recording, error)
}

// Overseer reads whose sessions a member oversees (authz.Service).
type Overseer interface {
	Oversight(ctx context.Context, org, user uuid.UUID) (authz.Scope, error)
}

// RecordingChannel is a recorded channel.
type RecordingChannel struct {
	Channel   int       `json:"channel"`
	Status    string    `json:"status"`
	SizeBytes int64     `json:"size_bytes"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
}

// RecordingSession is a connection and its recordings.
type RecordingSession struct {
	ConnectionID uuid.UUID          `json:"connection_id"`
	UserID       uuid.UUID          `json:"user_id"`
	Username     string             `json:"username"`
	AccountID    uuid.UUID          `json:"account_id"`
	Account      string             `json:"account"`
	AssetID      uuid.UUID          `json:"asset_id"`
	Asset        string             `json:"asset"`
	Protocol     string             `json:"protocol"`
	StartedAt    *time.Time         `json:"started_at,omitempty"`
	EndedAt      *time.Time         `json:"ended_at,omitempty"`
	Recordings   []RecordingChannel `json:"recordings"`
}

// exporter returns the member of the query's user parameter when they
// may export the recordings of connection id; it answers the refusal
// itself otherwise. A connection outside what they oversee is not
// found, as in the console.
func (h *Handler) exporter(w http.ResponseWriter, r *http.Request, c call, id uuid.UUID) (iam.User, bool) {
	ctx := r.Context()
	if h.Recordings == nil || h.Scopes == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return iam.User{}, false
	}
	uid, err := uuid.Parse(r.URL.Query().Get("user"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return iam.User{}, false
	}
	if !h.entitled(w, r, c) {
		return iam.User{}, false
	}
	u, ok, err := h.member(ctx, c.org, uid)
	if err == nil && ok && (u.Status != "active" || u.External) {
		ok = false
	}
	if ok && err == nil {
		var perms authz.Set
		if perms, err = h.Authz.Permissions(ctx, c.org, u); err == nil {
			ok = perms.Has(authz.RecordingsExport)
		}
	}
	if err != nil {
		h.internal(w, r, err)
		return iam.User{}, false
	}
	if !ok {
		fail(w, http.StatusForbidden, "FORBIDDEN")
		return iam.User{}, false
	}
	scope, err := h.Scopes.Oversight(ctx, c.org, u.ID)
	if err != nil {
		h.internal(w, r, err)
		return iam.User{}, false
	}
	var owner uuid.UUID
	err = h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT user_id FROM connections WHERE org_id = $1 AND id = $2", c.org, id).Scan(&owner)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return iam.User{}, false
	case err != nil:
		h.internal(w, r, err)
		return iam.User{}, false
	case !scope.Covers(owner):
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return iam.User{}, false
	}
	return u, true
}

// recordingSession answers a connection and its recordings.
func (h *Handler) recordingSession(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if _, ok := h.exporter(w, r, c, id); !ok {
		return
	}
	ctx := r.Context()
	s := RecordingSession{ConnectionID: id, Recordings: []RecordingChannel{}}
	err = h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT c.user_id, u.username, c.account_id, ac.username, c.asset_id, a.name, c.protocol, c.started_at, c.ended_at
			FROM connections c
			JOIN users u ON u.id = c.user_id
			JOIN history_accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id
			JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
			WHERE c.org_id = $1 AND c.id = $2`, c.org, id).Scan(&s.UserID, &s.Username, &s.AccountID, &s.Account, &s.AssetID, &s.Asset,
			&s.Protocol, &s.StartedAt, &s.EndedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	} else if err != nil {
		h.internal(w, r, err)
		return
	}
	recs, err := h.Recordings.Recordings(ctx, c.org, id)
	if err != nil && !errors.Is(err, connect.ErrNotFound) {
		h.internal(w, r, err)
		return
	}
	for _, rec := range recs {
		status := rec.Status
		if rec.PurgedAt != nil {
			status = "purged" // retention removed the object
		}
		s.Recordings = append(s.Recordings, RecordingChannel{Channel: rec.Channel, Status: status, SizeBytes: rec.Size,
			StartedAt: rec.StartedAt, EndedAt: rec.EndedAt})
	}
	write(w, http.StatusOK, s)
}

// recordingStream sends a channel's asciicast, audited as an export.
func (h *Handler) recordingStream(w http.ResponseWriter, r *http.Request, c call) {
	id, err1 := uuid.Parse(r.PathValue("id"))
	channel, err2 := strconv.Atoi(r.PathValue("channel"))
	export, err3 := uuid.Parse(r.URL.Query().Get("export"))
	if err1 != nil || err2 != nil || err3 != nil || channel < 1 || export == uuid.Nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	u, ok := h.exporter(w, r, c, id)
	if !ok {
		return
	}
	body, _, err := h.Recordings.ExportRecording(r.Context(), c.org, id, channel, u, c.module, export)
	switch {
	case errors.Is(err, connect.ErrNoRecording):
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	case errors.Is(err, connect.ErrRecordingCorrupt):
		h.Log.ErrorContext(r.Context(), "recording object does not match its record", "connection_id", id, "channel", channel)
		fail(w, http.StatusConflict, "RECORDING_CORRUPT")
		return
	case errors.Is(err, connect.ErrRecordingUnavailable):
		fail(w, http.StatusConflict, "RECORDING_UNAVAILABLE")
		return
	case errors.Is(err, connect.ErrRecordingStorage):
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	case err != nil:
		h.internal(w, r, err)
		return
	}
	defer func() { _ = body.Close() }()
	br := bufio.NewReaderSize(body, 64<<10)
	if _, err := br.Peek(1); err != nil && !errors.Is(err, io.EOF) {
		fail(w, http.StatusConflict, "RECORDING_CORRUPT")
		return
	}
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	buf := make([]byte, 64<<10)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			// A damaged segment: the stream is cut, never ended as if
			// whole.
			h.Log.ErrorContext(r.Context(), "recording does not decrypt", "connection_id", id, "channel", channel)
			panic(http.ErrAbortHandler)
		}
	}
}
