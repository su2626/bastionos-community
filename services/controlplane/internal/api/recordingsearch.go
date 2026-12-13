// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// SearchRecordings implements GET /orgs/{orgId}/recording-search (ADR-0122).
func (s *Server) SearchRecordings(ctx context.Context, req apigen.SearchRecordingsRequestObject) (apigen.SearchRecordingsResponseObject, error) {
	c, visible, allowed, err := s.recordingsCaller(ctx, req.OrgId)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.SearchRecordings404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.SearchRecordings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	scope, err := s.oversight(ctx, req.OrgId, c)
	if err != nil {
		return nil, err
	}
	bad := func(detail string) (apigen.SearchRecordingsResponseObject, error) {
		return apigen.SearchRecordings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(detail)}, nil
	}
	p := req.Params
	var at connect.CommandCursor
	if p.Cursor != nil {
		if at, err = connect.DecodeCommandCursor(*p.Cursor); err != nil {
			return bad("Invalid cursor.")
		}
	}
	f := connect.TextFilter{Query: p.Q, User: deref(p.User), Asset: deref(p.Asset), Within: scope.Within()}
	if p.Protocol != nil {
		f.Protocol = *p.Protocol
	}
	if p.From != nil {
		f.From = *p.From
	}
	if p.Until != nil {
		f.Until = *p.Until
	}
	var session uuid.UUID
	if pr, ok := PrincipalFrom(ctx); ok {
		session = pr.Session.ID
	}
	res, err := s.Connections.SearchRecordings(ctx, req.OrgId, f, c.user, session, at, deref(p.Limit))
	switch {
	case errors.Is(err, connect.ErrRecordingSearchOff):
		return apigen.SearchRecordings409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"RECORDING_SEARCH_OFF", "Search in recordings is turned off on this installation")}, nil
	case errors.Is(err, connect.ErrTextFilter):
		return bad(fmt.Sprintf("q must hold %d to %d characters; from must be before until.", connect.MinTextQuery, connect.MaxTextQuery))
	case err != nil:
		return nil, err
	}
	out := apigen.RecordingSearchPage{Items: []apigen.RecordingSearchSession{}, Total: res.Total, TotalExact: res.TotalExact,
		Pending: res.Pending}
	for _, m := range res.Items {
		sm := apigen.RecordingSearchSession{ConnectionId: m.Connection, UserId: m.User, Username: m.Username,
			AssetName: m.AssetName, AccountUsername: m.AccountName, Protocol: m.Protocol, AuthorizedAt: m.AuthorizedAt,
			StartedAt: m.StartedAt, EndedAt: m.EndedAt, Hits: m.Hits, Items: []apigen.RecordingSearchHit{}}
		if m.UserDisplay != "" {
			sm.UserDisplayName = &m.UserDisplay
		}
		if m.AssetAddress != "" {
			sm.AssetAddress = &m.AssetAddress
		}
		for _, h := range m.Items {
			sm.Items = append(sm.Items, apigen.RecordingSearchHit{Kind: apigen.RecordingSearchHitKind(h.Kind),
				Channel: h.Channel, At: h.At, OffsetMs: h.OffsetMS, Text: h.Text})
		}
		out.Items = append(out.Items, sm)
	}
	if res.Next != "" {
		out.NextCursor = &res.Next
	}
	noStore := "no-store"
	return apigen.SearchRecordings200JSONResponse{Body: out, Headers: apigen.SearchRecordings200ResponseHeaders{CacheControl: &noStore}}, nil
}
