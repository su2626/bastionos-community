// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/netip"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Ad hoc commands (ADR-0035): one command on several SSH accounts.

func toAPIAdhocRun(r connect.AdhocRun, targets bool) apigen.AdhocRun {
	out := apigen.AdhocRun{Id: r.ID, OrgId: r.Org, UserId: r.User, Username: r.Username, Command: r.Command, Redacted: r.Redacted,
		CreatedAt: r.CreatedAt, TargetsTotal: r.Total, TargetsRefused: r.RefusedCount, TargetsOpened: r.Opened}
	if !targets {
		return out
	}
	ts := make([]apigen.AdhocTarget, 0, len(r.Targets))
	for _, t := range r.Targets {
		at := apigen.AdhocTarget{AccountId: t.Account, AssetName: t.AssetName, AccountUsername: t.Username,
			ConnectionId: t.Connection, ExitStatus: t.ExitStatus}
		if t.Refused != "" {
			refused := apigen.AdhocTargetRefusal(t.Refused)
			at.Refused = &refused
		}
		if t.PolicyName != "" {
			at.PolicyName = &t.PolicyName
		}
		if t.Status != "" {
			status := apigen.AdhocTargetStatus(t.Status)
			at.Status = &status
		}
		if t.Reason != "" {
			at.Reason = &t.Reason
		}
		ts = append(ts, at)
	}
	out.Targets = &ts
	return out
}

// adhocScope says whose runs the caller may read: nil for every run (with
// sessions:read over the whole organization), those of the people they
// oversee with sessions:read (ADR-0069), the caller's own otherwise.
// visible is false when the caller may not see the organization.
func (s *Server) adhocScope(ctx context.Context, org uuid.UUID) ([]uuid.UUID, bool, error) {
	c, visible, all, err := s.connectionsCaller(ctx, org, authz.SessionsRead, false)
	if err != nil || !visible {
		return nil, false, err
	}
	if !all {
		return []uuid.UUID{c.user.ID}, true, nil
	}
	scope, err := s.oversight(ctx, org, c)
	return scope.Within(), err == nil, err
}

// ListAdhocRuns implements GET /orgs/{orgId}/adhoc-runs.
func (s *Server) ListAdhocRuns(ctx context.Context, req apigen.ListAdhocRunsRequestObject) (apigen.ListAdhocRunsResponseObject, error) {
	user, visible, err := s.adhocScope(ctx, req.OrgId)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAdhocRuns404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListAdhocRuns400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	runs, next, err := s.Connections.ListAdhocRuns(ctx, req.OrgId, user, p)
	if err != nil {
		return nil, err
	}
	out := apigen.AdhocRunPage{Items: []apigen.AdhocRun{}}
	for _, r := range runs {
		out.Items = append(out.Items, toAPIAdhocRun(r, false))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListAdhocRuns200JSONResponse(out), nil
}

// CreateAdhocRun implements POST /orgs/{orgId}/adhoc-runs.
func (s *Server) CreateAdhocRun(ctx context.Context, req apigen.CreateAdhocRunRequestObject) (apigen.CreateAdhocRunResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("ad hoc run without principal")
	}
	if req.Body == nil {
		return apigen.CreateAdhocRun400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	r, err := s.Connections.CreateAdhocRun(ctx, p.User, p.Session.ID, req.OrgId, req.Body.Command, req.Body.AccountIds, client)
	switch {
	case errors.Is(err, connect.ErrTargetNotFound):
		return apigen.CreateAdhocRun404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateAdhocRun400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A command of 1 to 4,096 bytes (no NUL) and 1 to 500 distinct SSH accounts are required.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateAdhocRun201JSONResponse(toAPIAdhocRun(r, true)), nil
}

// GetAdhocRun implements GET /orgs/{orgId}/adhoc-runs/{runId}.
func (s *Server) GetAdhocRun(ctx context.Context, req apigen.GetAdhocRunRequestObject) (apigen.GetAdhocRunResponseObject, error) {
	nf := apigen.GetAdhocRun404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	user, visible, err := s.adhocScope(ctx, req.OrgId)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	}
	r, err := s.Connections.GetAdhocRun(ctx, req.OrgId, req.RunId, user)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case err != nil:
		return nil, err
	}
	return apigen.GetAdhocRun200JSONResponse(toAPIAdhocRun(r, true)), nil
}

// CreateAdhocTickets implements POST /orgs/{orgId}/adhoc-runs/{runId}/tickets.
func (s *Server) CreateAdhocTickets(ctx context.Context, req apigen.CreateAdhocTicketsRequestObject) (apigen.CreateAdhocTicketsResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("ad hoc tickets without principal")
	}
	if req.Body == nil {
		return apigen.CreateAdhocTickets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	ts, err := s.Connections.AdhocTickets(ctx, p.User, p.Session.ID, req.OrgId, req.RunId, req.Body.AccountIds, client)
	switch {
	case errors.Is(err, connect.ErrTargetNotFound):
		return apigen.CreateAdhocTickets404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateAdhocTickets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("1 to 50 distinct accounts are required.")}, nil
	case err != nil:
		return nil, err
	}
	out := apigen.AdhocTicketList{Items: []apigen.AdhocTicket{}}
	for _, t := range ts {
		out.Items = append(out.Items, apigen.AdhocTicket{AccountId: t.Account, Ticket: t.Token, ExpiresAt: t.ExpiresAt})
	}
	return apigen.CreateAdhocTickets201JSONResponse{Body: out, Headers: apigen.CreateAdhocTickets201ResponseHeaders{CacheControl: &noStore}}, nil
}
