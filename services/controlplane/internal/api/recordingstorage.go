// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/recstore"
)

// The storage of session recordings, chosen by the installation's
// administrators (ADR-0166).

func (s *Server) recordingStorageCaller(ctx context.Context, perm authz.Permission) (caller, bool, error) {
	if s.RecordingStorage == nil {
		return caller{}, false, errors.New("recording storage not configured")
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(perm), nil
}

func (s *Server) toAPIRecordingStorage(st recstore.Settings) apigen.RecordingStorage {
	out := apigen.RecordingStorage{Enabled: s.RecordingStorage.Enabled(), Kind: apigen.RecordingStorageKindInstallation, CanDelete: st.CanDelete,
		UpdatedAt: st.UpdatedAt, UpdatedBy: optText(st.UpdatedByName), Elsewhere: st.Elsewhere, ElsewhereBytes: st.ElsewhereBytes, FormerCopies: st.Left,
		Move: apigen.RecordingMove{State: apigen.RecordingMoveState(st.Move.State), StartedAt: st.Move.Started, EndedAt: st.Move.Ended,
			Moved: st.Move.Moved, Failed: st.Move.Failed, Error: optText(st.Move.Error)}}
	if b := st.Chosen; b != nil {
		out.Kind = apigen.RecordingStorageKindS3
		out.S3 = &apigen.RecordingBucket{Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix, PathStyle: b.PathStyle,
			CaPem: b.CAPEM, AccessKey: b.AccessKey}
	}
	return out
}

func fromAPIBucket(b apigen.RecordingBucketInput) recstore.Update {
	return recstore.Update{Bucket: &recstore.Bucket{Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix, PathStyle: b.PathStyle,
		CAPEM: b.CaPem, AccessKey: b.AccessKey}, Secret: b.SecretKey}
}

const (
	storageInvalid = "Invalid storage: an https:// base URL without a path (empty for AWS S3), a bucket name, an access key, and PEM certificates if any."
	//nolint:gosec // G101: a message, not a secret.
	storageSecretAgain = "The endpoint or the access key changes: give the secret key again."
)

// storageBadRequest is the message of a refused storage, "" for another
// error.
func storageBadRequest(err error) string {
	switch {
	case errors.Is(err, recstore.ErrInvalid):
		return storageInvalid
	case errors.Is(err, recstore.ErrSecretRequired):
		return storageSecretAgain
	}
	return ""
}

func storageConflict(code, detail string) apigen.ConflictApplicationProblemPlusJSONResponse {
	return apigen.ConflictApplicationProblemPlusJSONResponse(newProblem(http.StatusConflict, code, "Not done", detail))
}

// GetRecordingStorage implements GET /installation/recording-storage.
func (s *Server) GetRecordingStorage(ctx context.Context, _ apigen.GetRecordingStorageRequestObject) (apigen.GetRecordingStorageResponseObject, error) {
	_, ok, err := s.recordingStorageCaller(ctx, authz.InstallSystemRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetRecordingStorage403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.RecordingStorage.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.GetRecordingStorage200JSONResponse(s.toAPIRecordingStorage(st)), nil
}

// SetRecordingStorage implements PUT /installation/recording-storage.
func (s *Server) SetRecordingStorage(ctx context.Context, req apigen.SetRecordingStorageRequestObject) (apigen.SetRecordingStorageResponseObject, error) {
	c, ok, err := s.recordingStorageCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetRecordingStorage403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	var u recstore.Update
	switch {
	case req.Body.Kind == apigen.RecordingStorageKindS3 && req.Body.S3 != nil:
		u = fromAPIBucket(*req.Body.S3)
	case req.Body.Kind == apigen.RecordingStorageKindInstallation && req.Body.S3 == nil:
	default:
		return apigen.SetRecordingStorage400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(storageInvalid)}, nil
	}
	st, err := s.RecordingStorage.Set(ctx, u, c.user)
	var refused *recstore.TestError
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case storageBadRequest(err) != "":
		return apigen.SetRecordingStorage400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(storageBadRequest(err))}, nil
	case errors.As(err, &refused):
		return apigen.SetRecordingStorage409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: storageConflict("STORAGE_REFUSED", refused.Error())}, nil
	case errors.Is(err, recstore.ErrNoRecording):
		return apigen.SetRecordingStorage409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: storageConflict("RECORDING_DISABLED",
			"This installation records no session: it has no object storage or no OpenBao.")}, nil
	case errors.Is(err, recstore.ErrUnavailable):
		return apigen.SetRecordingStorage503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	default:
		return nil, err
	}
	out := s.toAPIRecordingStorage(st)
	s.Log.Info("storage of recordings changed", "by", c.user.ID, "kind", out.Kind)
	return apigen.SetRecordingStorage200JSONResponse(out), nil
}

// TestRecordingStorage implements POST /installation/recording-storage/test.
func (s *Server) TestRecordingStorage(ctx context.Context, req apigen.TestRecordingStorageRequestObject) (apigen.TestRecordingStorageResponseObject, error) {
	_, ok, err := s.recordingStorageCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.TestRecordingStorage403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	canDelete, err := s.RecordingStorage.Test(ctx, fromAPIBucket(*req.Body))
	var refused *recstore.TestError
	switch {
	case err == nil:
		return apigen.TestRecordingStorage200JSONResponse{Ok: true, CanDelete: canDelete}, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case storageBadRequest(err) != "":
		return apigen.TestRecordingStorage400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(storageBadRequest(err))}, nil
	case errors.As(err, &refused):
		return apigen.TestRecordingStorage200JSONResponse{Error: optText(refused.Error())}, nil
	case errors.Is(err, recstore.ErrUnavailable):
		return apigen.TestRecordingStorage503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	return nil, err
}

// MoveRecordings implements POST /installation/recording-storage/move.
func (s *Server) MoveRecordings(ctx context.Context, _ apigen.MoveRecordingsRequestObject) (apigen.MoveRecordingsResponseObject, error) {
	c, ok, err := s.recordingStorageCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.MoveRecordings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.RecordingStorage.StartMove(ctx, c.user)
	conflict := func(detail string) (apigen.MoveRecordingsResponseObject, error) {
		return apigen.MoveRecordings409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: storageConflict("CONFLICT", detail)}, nil
	}
	switch {
	case errors.Is(err, recstore.ErrMoving):
		return conflict("Recordings are being moved already.")
	case errors.Is(err, recstore.ErrNothingToMove), errors.Is(err, recstore.ErrNoRecording):
		return conflict("Every recording is in the chosen storage.")
	case err != nil:
		return nil, err
	}
	return apigen.MoveRecordings200JSONResponse(s.toAPIRecordingStorage(st)), nil
}

// StopMovingRecordings implements DELETE /installation/recording-storage/move.
func (s *Server) StopMovingRecordings(ctx context.Context, _ apigen.StopMovingRecordingsRequestObject) (apigen.StopMovingRecordingsResponseObject, error) {
	c, ok, err := s.recordingStorageCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.StopMovingRecordings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.RecordingStorage.StopMove(ctx, c.user)
	if err != nil {
		return nil, err
	}
	return apigen.StopMovingRecordings200JSONResponse(s.toAPIRecordingStorage(st)), nil
}
