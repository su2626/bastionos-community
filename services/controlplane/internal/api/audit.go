// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// ListAuditEvents implements GET /orgs/{orgId}/audit-events.
func (s *Server) ListAuditEvents(ctx context.Context, req apigen.ListAuditEventsRequestObject) (apigen.ListAuditEventsResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListAuditEvents404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	}
	if !c.may(authz.AuditRead, authz.InstallAuditRead) {
		return apigen.ListAuditEvents403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	limit := 50
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	var before int64
	if req.Params.Cursor != nil {
		if before, err = strconv.ParseInt(*req.Params.Cursor, 10, 64); err != nil || before < 1 {
			return apigen.ListAuditEvents400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid cursor."))}, nil
		}
	}
	var f audit.Filter
	if v := req.Params.Category; v != nil {
		f.Category = string(*v)
	}
	if v := req.Params.Outcome; v != nil {
		f.Outcome = string(*v)
	}
	if v := req.Params.Actor; v != nil {
		f.ActorID = *v
	}
	if v := req.Params.From; v != nil {
		f.From = *v
	}
	if v := req.Params.Until; v != nil {
		f.Until = *v
	}
	if !f.From.IsZero() && !f.Until.IsZero() && !f.From.Before(f.Until) {
		return apigen.ListAuditEvents400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "from must be before until."))}, nil
	}
	recs, next, err := s.Audit.Search(ctx, req.OrgId, f, before, limit)
	if err != nil {
		return nil, err
	}
	page := rawAuditPage{Items: make([]rawAuditEvent, 0, len(recs))}
	for _, r := range recs {
		page.Items = append(page.Items, rawAuditEvent{Hash: r.Hash, Envelope: r.Envelope})
	}
	if next > 0 {
		page.NextCursor = strconv.FormatInt(next, 10)
	}
	return page, nil
}

// rawAuditPage returns envelopes as stored, so a client can recompute
// their hashes from the bytes it receives.
type rawAuditPage struct {
	Items      []rawAuditEvent `json:"items"`
	NextCursor string          `json:"next_cursor,omitempty"`
}

type rawAuditEvent struct {
	Hash     string          `json:"hash"`
	Envelope json.RawMessage `json:"envelope"`
}

func (p rawAuditPage) VisitListAuditEventsResponse(w http.ResponseWriter) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}
