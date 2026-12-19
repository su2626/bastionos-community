// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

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

// GetAuditSummary implements GET /orgs/{orgId}/audit-summary.
func (s *Server) GetAuditSummary(ctx context.Context, req apigen.GetAuditSummaryRequestObject) (apigen.GetAuditSummaryResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.GetAuditSummary404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.AuditRead, authz.InstallAuditRead) {
		return apigen.GetAuditSummary403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	days := 7
	if req.Params.Days != nil {
		days = *req.Params.Days
	}
	if days < 1 || days > audit.MaxSummaryDays {
		return apigen.GetAuditSummary400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("days must be between 1 and 31.")}, nil
	}
	loc := time.UTC
	if tz := deref(req.Params.Tz); tz != "" && tz != "UTC" {
		// Only names from the time zone database: LoadLocation also reads
		// files, so a path is refused before it gets there.
		if len(tz) > 64 || strings.ContainsAny(tz, ".\\") || strings.HasPrefix(tz, "/") {
			return apigen.GetAuditSummary400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown time zone.")}, nil
		}
		if loc, err = time.LoadLocation(tz); err != nil {
			return apigen.GetAuditSummary400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown time zone.")}, nil
		}
	}
	sum, err := s.Audit.Summarize(ctx, req.OrgId, days, loc, time.Now())
	if err != nil {
		return nil, err
	}
	counts := func(x audit.SummaryCounts) apigen.AuditCounts {
		return apigen.AuditCounts{Sessions: x.Sessions, Commands: x.Commands, CommandsRefused: x.CommandsRefused, Transfers: x.Transfers,
			AccessDenied: x.AccessDenied, Logins: x.Logins, LoginsFailed: x.LoginsFailed, AdminChanges: x.AdminChanges, Events: x.Events}
	}
	out := apigen.AuditSummary{Totals: counts(sum.Totals)}
	for _, d := range sum.Days {
		k := counts(d.SummaryCounts)
		out.Days = append(out.Days, struct {
			AccessDenied    int                `json:"access_denied"`
			AdminChanges    int                `json:"admin_changes"`
			Commands        int                `json:"commands"`
			CommandsRefused int                `json:"commands_refused"`
			Day             openapi_types.Date `json:"day"`
			Events          int                `json:"events"`
			Logins          int                `json:"logins"`
			LoginsFailed    int                `json:"logins_failed"`
			Sessions        int                `json:"sessions"`
			Transfers       int                `json:"transfers"`
		}{k.AccessDenied, k.AdminChanges, k.Commands, k.CommandsRefused,
			openapi_types.Date{Time: time.Date(d.Day.Year(), d.Day.Month(), d.Day.Day(), 0, 0, 0, 0, time.UTC)},
			k.Events, k.Logins, k.LoginsFailed, k.Sessions, k.Transfers})
	}
	for _, a := range sum.Top {
		u := struct {
			CommandsRefused int     `json:"commands_refused"`
			Display         *string `json:"display,omitempty"`
			Id              string  `json:"id"`
			Sessions        int     `json:"sessions"`
		}{CommandsRefused: a.Refused, Id: a.ID, Sessions: a.Sessions}
		if a.Display != "" {
			u.Display = &a.Display
		}
		out.TopUsers = append(out.TopUsers, u)
	}
	if out.TopUsers == nil {
		out.TopUsers = []struct {
			CommandsRefused int     `json:"commands_refused"`
			Display         *string `json:"display,omitempty"`
			Id              string  `json:"id"`
			Sessions        int     `json:"sessions"`
		}{}
	}
	return apigen.GetAuditSummary200JSONResponse{Body: out, Headers: apigen.GetAuditSummary200ResponseHeaders{CacheControl: &noStore}}, nil
}
