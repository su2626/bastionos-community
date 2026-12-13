// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Session sharing (ADR-0037): invitations by the user of a connection,
// joined by the invitee through the gateway.

func toAPIShare(sh connect.Share, now time.Time) apigen.Share {
	out := apigen.Share{Id: sh.ID, ConnectionId: sh.Connection, OwnerId: sh.Owner, OwnerUsername: sh.OwnerName, UserId: sh.User,
		Username: sh.Username, Mode: apigen.ShareMode(sh.Mode), CreatedAt: sh.CreatedAt, ExpiresAt: sh.ExpiresAt, RevokedAt: sh.RevokedAt,
		InForce: sh.InForce(now), AssetName: sh.AssetName, AccountUsername: sh.AccountName, JoinedAt: sh.Joined}
	if sh.Guest {
		// A guest has no user: the invitation stands for them (ADR-0123).
		t := true
		out.Guest, out.UserId = &t, sh.ID
		out.GuestOpenedAt, out.GuestAdmittedAt = sh.GuestOpenedAt, sh.GuestAdmittedAt
		if sh.GuestAddress != "" {
			a := sh.GuestAddress
			out.GuestAddress = &a
		}
	}
	return out
}

// sharesCaller is the caller of a sharing operation, and their console
// session: any member of the organization.
func (s *Server) sharesCaller(ctx context.Context, org uuid.UUID) (c caller, session uuid.UUID, visible bool, err error) {
	if s.Connections == nil {
		return c, uuid.Nil, false, errors.New("connections not configured")
	}
	if c, err = s.caller(ctx, org); err != nil {
		return c, uuid.Nil, false, err
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return c, uuid.Nil, false, errors.New("sharing without principal")
	}
	return c, p.Session.ID, c.visible(), nil
}

// ListShares implements GET /orgs/{orgId}/connections/{connectionId}/shares.
func (s *Server) ListShares(ctx context.Context, req apigen.ListSharesRequestObject) (apigen.ListSharesResponseObject, error) {
	c, _, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.ListShares404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	// With sessions:read, the invitations to the connections in the
	// caller's scope (ADR-0069); their own otherwise.
	admin := c.may(authz.SessionsRead, authz.InstallOrgsRead)
	if admin {
		if admin, err = s.oversees(ctx, req.OrgId, c, req.ConnectionId); err != nil {
			return nil, err
		}
	}
	shares, err := s.Connections.Shares(ctx, req.OrgId, req.ConnectionId, c.user.ID, admin)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	now := time.Now()
	out := apigen.SharePage{Items: []apigen.Share{}}
	for _, sh := range shares {
		out.Items = append(out.Items, toAPIShare(sh, now))
	}
	return apigen.ListShares200JSONResponse(out), nil
}

// CreateShare implements POST /orgs/{orgId}/connections/{connectionId}/shares.
func (s *Server) CreateShare(ctx context.Context, req apigen.CreateShareRequestObject) (apigen.CreateShareResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.CreateShare404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	mode := connect.ShareObserve
	if req.Body.Mode != nil {
		mode = string(*req.Body.Mode)
	}
	var ttl time.Duration
	if m := req.Body.ExpiresInMinutes; m != nil {
		if *m < 1 || *m > int(connect.MaxShareTTL/time.Minute) {
			return apigen.CreateShare400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
				"expires_in_minutes must be between 1 and 480.")}, nil
		}
		ttl = time.Duration(*m) * time.Minute
	}
	sh, err := s.Connections.CreateShare(ctx, req.OrgId, req.ConnectionId, c.user, session, req.Body.Username, mode, ttl)
	switch {
	case errors.Is(err, connect.ErrShareInvalid):
		return apigen.CreateShare400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Name another active member of the organization, and a mode of observe or control.")}, nil
	case errors.Is(err, connect.ErrNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrNotOwner):
		return apigen.CreateShare403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case errors.Is(err, connect.ErrState):
		return apigen.CreateShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"CONNECTION_ENDED", "Only an active SSH connection can be shared")}, nil
	case errors.Is(err, connect.ErrShareExists):
		return apigen.CreateShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"SHARE_EXISTS", "This member already has an invitation to this connection")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateShare201JSONResponse(toAPIShare(sh, time.Now())), nil
}

// UpdateShare implements PATCH /orgs/{orgId}/shares/{shareId}.
func (s *Server) UpdateShare(ctx context.Context, req apigen.UpdateShareRequestObject) (apigen.UpdateShareResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.UpdateShare404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	sh, err := s.Connections.SetShareMode(ctx, req.OrgId, req.ShareId, c.user, session, string(req.Body.Mode))
	switch {
	case errors.Is(err, connect.ErrShareInvalid):
		return apigen.UpdateShare400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"The mode is observe or control.")}, nil
	case errors.Is(err, connect.ErrShareNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrGuestControlOff):
		return apigen.UpdateShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"GUEST_CONTROL_OFF", "Guests may only watch in this organization")}, nil
	case errors.Is(err, connect.ErrShareEnded):
		return apigen.UpdateShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"SHARE_ENDED", "The invitation is no longer in force")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateShare200JSONResponse(toAPIShare(sh, time.Now())), nil
}

// RevokeShare implements POST /orgs/{orgId}/shares/{shareId}/revoke.
func (s *Server) RevokeShare(ctx context.Context, req apigen.RevokeShareRequestObject) (apigen.RevokeShareResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.RevokeShare404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	admin := c.may(authz.SessionsTerminate, authz.InstallOrgsWrite)
	if admin {
		scope, err := s.oversight(ctx, req.OrgId, c)
		if err != nil {
			return nil, err
		}
		if !scope.All {
			owner, err := s.Connections.ShareOwner(ctx, req.OrgId, req.ShareId)
			if errors.Is(err, connect.ErrShareNotFound) {
				return nf, nil
			} else if err != nil {
				return nil, err
			}
			admin = scope.Covers(owner)
		}
	}
	sh, err := s.Connections.RevokeShare(ctx, req.OrgId, req.ShareId, c.user, session, admin)
	if errors.Is(err, connect.ErrShareNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RevokeShare200JSONResponse(toAPIShare(sh, time.Now())), nil
}

// CreateShareTicket implements POST /orgs/{orgId}/shares/{shareId}/tickets.
func (s *Server) CreateShareTicket(ctx context.Context, req apigen.CreateShareTicketRequestObject) (apigen.CreateShareTicketResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.CreateShareTicket404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	t, err := s.Connections.CreateShareTicket(ctx, req.OrgId, req.ShareId, c.user, session, client)
	switch {
	case errors.Is(err, connect.ErrShareNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrShareEnded):
		return apigen.CreateShareTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"SHARE_ENDED", "The invitation is no longer in force")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateShareTicket201JSONResponse{Body: apigen.ShareTicket{Ticket: t.Token, ExpiresAt: t.ExpiresAt},
		Headers: apigen.CreateShareTicket201ResponseHeaders{CacheControl: &noStore}}, nil
}

// ListMyShares implements GET /orgs/{orgId}/my-shares.
func (s *Server) ListMyShares(ctx context.Context, req apigen.ListMySharesRequestObject) (apigen.ListMySharesResponseObject, error) {
	c, _, visible, err := s.sharesCaller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	} else if !visible {
		return apigen.ListMyShares404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	shares, err := s.Connections.MyShares(ctx, req.OrgId, c.user.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := apigen.SharePage{Items: []apigen.Share{}}
	for _, sh := range shares {
		out.Items = append(out.Items, toAPIShare(sh, now))
	}
	return apigen.ListMyShares200JSONResponse(out), nil
}

// ListMyConnections implements GET /orgs/{orgId}/my-connections.
func (s *Server) ListMyConnections(ctx context.Context, req apigen.ListMyConnectionsRequestObject) (apigen.ListMyConnectionsResponseObject, error) {
	c, _, visible, err := s.sharesCaller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	} else if !visible {
		return apigen.ListMyConnections404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	conns, err := s.Connections.Own(ctx, req.OrgId, c.user.ID)
	if err != nil {
		return nil, err
	}
	out := apigen.ConnectionPage{Items: []apigen.Connection{}}
	for _, cn := range conns {
		out.Items = append(out.Items, toAPIConnection(cn))
	}
	return apigen.ListMyConnections200JSONResponse(out), nil
}
