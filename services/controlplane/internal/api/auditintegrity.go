// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// GetAuditIntegrity implements GET /orgs/{orgId}/audit-integrity
// (ADR-0054).
func (s *Server) GetAuditIntegrity(ctx context.Context, req apigen.GetAuditIntegrityRequestObject) (apigen.GetAuditIntegrityResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.GetAuditIntegrity404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	}
	if !c.may(authz.AuditRead, authz.InstallAuditRead) {
		return apigen.GetAuditIntegrity403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	var out apigen.AuditIntegrity
	if s.AuditKeys == nil {
		// No signing key: only the chain itself.
		n, err := s.Audit.Verify(ctx, req.OrgId)
		out.Events, out.Status = n, apigen.AuditIntegrityStatus(audit.IntegrityUnsigned)
		if errors.Is(err, audit.ErrBroken) {
			detail := err.Error()
			out.Status, out.Detail = apigen.AuditIntegrityStatus(audit.IntegrityBroken), &detail
		} else if err != nil {
			return nil, err
		}
		return apigen.GetAuditIntegrity200JSONResponse{Body: out, Headers: apigen.GetAuditIntegrity200ResponseHeaders{CacheControl: &noStore}}, nil
	}
	keys, err := s.AuditKeys.PublicKeys(ctx)
	if err != nil {
		return apigen.GetAuditIntegrity503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	var anchor *audit.Anchor
	if s.AuditAnchors != nil {
		if anchor, err = audit.LoadAnchor(ctx, s.AuditAnchors, req.OrgId); err != nil {
			return apigen.GetAuditIntegrity503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
		}
	}
	in, err := s.Audit.Integrity(ctx, req.OrgId, keys, anchor)
	out.Events, out.Checkpoints, out.Unsigned, out.UnsignedSince = in.Events, in.Checkpoints, in.Unsigned, in.UnsignedSince
	if in.First > 1 {
		out.FirstSeq = &in.First
	}
	if cp := in.LastCheckpoint; cp != nil {
		out.LastCheckpoint = &struct {
			KeyVersion int       `json:"key_version"`
			Seq        int64     `json:"seq"`
			SignedAt   time.Time `json:"signed_at"`
		}{KeyVersion: cp.KeyVersion, Seq: cp.Seq, SignedAt: cp.SignedAt}
	}
	switch {
	case errors.Is(err, audit.ErrBroken):
		detail := err.Error()
		out.Status, out.Detail = apigen.AuditIntegrityStatus(audit.IntegrityBroken), &detail
	case err != nil:
		return nil, err
	default:
		every := s.AuditCheckpointEvery
		if every <= 0 {
			every = audit.DefaultCheckpointEvery
		}
		out.Status = apigen.AuditIntegrityStatus(in.Status(time.Now(), every))
	}
	return apigen.GetAuditIntegrity200JSONResponse{Body: out, Headers: apigen.GetAuditIntegrity200ResponseHeaders{CacheControl: &noStore}}, nil
}

// ListAuditCheckpointKeys implements GET /audit-checkpoint-keys.
func (s *Server) ListAuditCheckpointKeys(ctx context.Context, _ apigen.ListAuditCheckpointKeysRequestObject) (apigen.ListAuditCheckpointKeysResponseObject, error) {
	if _, err := s.installationCaller(ctx); err != nil {
		return nil, err
	}
	out := apigen.AuditCheckpointKeys{Items: []struct {
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"public_key"`
		Version     int    `json:"version"`
	}{}}
	if s.AuditKeys != nil {
		keys, err := s.AuditKeys.PublicKeys(ctx)
		if err != nil {
			return apigen.ListAuditCheckpointKeys503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
		}
		versions := make([]int, 0, len(keys))
		for v := range keys {
			versions = append(versions, v)
		}
		slices.Sort(versions)
		for _, v := range versions {
			out.Items = append(out.Items, struct {
				Fingerprint string `json:"fingerprint"`
				PublicKey   string `json:"public_key"`
				Version     int    `json:"version"`
			}{Fingerprint: audit.Fingerprint(keys[v]), PublicKey: base64.StdEncoding.EncodeToString(keys[v]), Version: v})
		}
	}
	return apigen.ListAuditCheckpointKeys200JSONResponse{Body: out, Headers: apigen.ListAuditCheckpointKeys200ResponseHeaders{CacheControl: &noStore}}, nil
}
