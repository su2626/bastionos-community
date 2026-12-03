// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// recordingsCaller checks recordings:read (EP-SSH-04). The installation
// equivalent is installation:audit:read: replaying is an audit action.
func (s *Server) recordingsCaller(ctx context.Context, req apigen.OrgId) (c caller, visible, allowed bool, err error) {
	if s.Connections == nil {
		return c, false, false, errors.New("connections not configured")
	}
	if c, err = s.caller(ctx, req); err != nil {
		return c, false, false, err
	}
	return c, c.visible(), c.may(authz.RecordingsRead, authz.InstallAuditRead), nil
}

// ListRecordings implements GET /orgs/{orgId}/connections/{connectionId}/recordings.
func (s *Server) ListRecordings(ctx context.Context, req apigen.ListRecordingsRequestObject) (apigen.ListRecordingsResponseObject, error) {
	who, visible, allowed, err := s.recordingsCaller(ctx, req.OrgId)
	nf := apigen.ListRecordings404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListRecordings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	recs, err := s.Connections.Recordings(ctx, req.OrgId, req.ConnectionId)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.RecordingList{Items: []apigen.Recording{}}
	for _, r := range recs {
		out.Items = append(out.Items, apigen.Recording{Id: r.ID, ConnectionId: r.Connection, Channel: r.Channel,
			Status: apigen.RecordingStatus(r.Status), SizeBytes: r.Size, StartedAt: r.StartedAt, EndedAt: r.EndedAt,
			PurgedAt: r.PurgedAt})
	}
	return apigen.ListRecordings200JSONResponse(out), nil
}

// ReplayRecording implements GET /orgs/{orgId}/connections/{connectionId}/recordings/{channel}.
func (s *Server) ReplayRecording(ctx context.Context, req apigen.ReplayRecordingRequestObject) (apigen.ReplayRecordingResponseObject, error) {
	who, visible, allowed, err := s.recordingsCaller(ctx, req.OrgId)
	nf := apigen.ReplayRecording404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ReplayRecording403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	unavailable := apigen.ReplayRecording409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
		"RECORDING_UNAVAILABLE", "This recording cannot be replayed")}
	corrupt := apigen.ReplayRecording409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
		"RECORDING_CORRUPT", "The stored recording is missing or was altered")}
	body, _, err := s.Connections.Replay(ctx, req.OrgId, req.ConnectionId, req.Channel, who.user)
	switch {
	case errors.Is(err, connect.ErrNoRecording):
		return nf, nil
	case errors.Is(err, connect.ErrRecordingCorrupt):
		s.recordingLog().Error("recording object does not match its record", "connection_id", req.ConnectionId,
			"channel", req.Channel)
		return corrupt, nil
	case errors.Is(err, connect.ErrRecordingUnavailable):
		return unavailable, nil
	case errors.Is(err, connect.ErrRecordingStorage):
		s.recordingLog().Warn("recording replay unavailable", "connection_id", req.ConnectionId, "error", err.Error())
		return apigen.ReplayRecording503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: apigen.UnavailableApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Recording storage unavailable", "Object storage or OpenBao did not answer. Retry later."))}, nil
	case err != nil:
		return nil, err
	}
	// The first segment is checked before the status is sent: a wrong key
	// or a damaged start is a clean 409, not a cut response.
	br := bufio.NewReaderSize(body, 64<<10)
	if _, err := br.Peek(1); err != nil && !errors.Is(err, io.EOF) {
		_ = body.Close()
		s.recordingLog().Error("recording does not decrypt", "connection_id", req.ConnectionId, "channel", req.Channel)
		return corrupt, nil
	}
	noStore := "no-store"
	return apigen.ReplayRecording200ApplicationxAsciicastResponse{
		Body:    &abortOnError{r: br, c: body},
		Headers: apigen.ReplayRecording200ResponseHeaders{CacheControl: &noStore},
	}, nil
}

func (s *Server) recordingLog() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// abortOnError cuts the HTTP connection when the recording turns out to be
// damaged after the status was sent: a response that ends normally must be
// the whole recording, and an error body appended to it would look like
// part of it.
type abortOnError struct {
	r io.Reader
	c io.Closer
}

func (a *abortOnError) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		panic(http.ErrAbortHandler)
	}
	return n, err
}

func (a *abortOnError) Close() error { return a.c.Close() }
