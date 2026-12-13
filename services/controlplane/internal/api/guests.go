// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Guest links (ADR-0123): the user of a connection invites someone
// without an account by link; the guest's page claims the link, waits to
// be admitted, then joins through the gateway.

var (
	errGuestAttempts = newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", "Retry in a minute.")
	errGuestLinkUsed = newProblem(http.StatusConflict, "GUEST_LINK_USED", "This link was already opened in another browser",
		"Ask the person who invited you for a new link.")
)

// CreateGuestShare implements POST /orgs/{orgId}/connections/{connectionId}/guest-shares.
func (s *Server) CreateGuestShare(ctx context.Context, req apigen.CreateGuestShareRequestObject) (apigen.CreateGuestShareResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.CreateGuestShare404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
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
		if *m < int(connect.MinGuestTTL/time.Minute) || *m > int(connect.MaxGuestTTL/time.Minute) {
			return apigen.CreateGuestShare400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
				"expires_in_minutes must be between 5 and 120.")}, nil
		}
		ttl = time.Duration(*m) * time.Minute
	}
	sh, token, err := s.Connections.CreateGuestShare(ctx, req.OrgId, req.ConnectionId, c.user, session, req.Body.Name, mode, ttl)
	switch {
	case errors.Is(err, connect.ErrShareInvalid):
		return apigen.CreateGuestShare400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Give the guest a name of 1 to 64 characters, and a mode of observe or control.")}, nil
	case errors.Is(err, connect.ErrNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrNotOwner):
		return apigen.CreateGuestShare403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case errors.Is(err, connect.ErrGuestLinksOff):
		return apigen.CreateGuestShare403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "GUEST_LINKS_OFF", "Guest links are off in this organization", ""))}, nil
	case errors.Is(err, connect.ErrGuestControlOff):
		return apigen.CreateGuestShare403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "GUEST_CONTROL_OFF", "Guests may only watch in this organization", ""))}, nil
	case errors.Is(err, connect.ErrState):
		return apigen.CreateGuestShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"CONNECTION_ENDED", "Only an active SSH or Telnet connection can be shared")}, nil
	case errors.Is(err, connect.ErrGuestTooMany):
		return apigen.CreateGuestShare409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"GUEST_LIMIT", "At most 5 guest links in force per connection")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateGuestShare201JSONResponse{Body: apigen.GuestShareCreated{Share: toAPIShare(sh, time.Now()), Token: token},
		Headers: apigen.CreateGuestShare201ResponseHeaders{CacheControl: &noStore}}, nil
}

// AdmitGuest implements POST /orgs/{orgId}/shares/{shareId}/admit.
func (s *Server) AdmitGuest(ctx context.Context, req apigen.AdmitGuestRequestObject) (apigen.AdmitGuestResponseObject, error) {
	c, session, visible, err := s.sharesCaller(ctx, req.OrgId)
	nf := apigen.AdmitGuest404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	} else if !visible {
		return nf, nil
	}
	sh, err := s.Connections.AdmitGuest(ctx, req.OrgId, req.ShareId, c.user, session)
	switch {
	case errors.Is(err, connect.ErrShareNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrShareEnded):
		return apigen.AdmitGuest409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"SHARE_ENDED", "The invitation is no longer in force")}, nil
	case errors.Is(err, connect.ErrGuestNotOpened):
		return apigen.AdmitGuest409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"GUEST_NOT_OPENED", "The guest has not opened the link yet")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.AdmitGuest200JSONResponse(toAPIShare(sh, time.Now())), nil
}

func toAPIGuestState(v connect.GuestView) apigen.GuestState {
	out := apigen.GuestState{Status: apigen.GuestStateStatus(v.Status), Mode: apigen.ShareMode(v.Mode),
		OwnerUsername: v.Share.OwnerName, AssetName: v.Share.AssetName, AccountUsername: v.Share.AccountName,
		GuestName: v.Share.Username, ExpiresAt: v.Share.ExpiresAt, Watermark: v.Watermark}
	if v.Reason != "" {
		r := apigen.GuestStateReason(v.Reason)
		out.Reason = &r
	}
	return out
}

// guestClaim is the claim a request presents, "" when none.
func guestClaim(c *string) string {
	if c == nil {
		return ""
	}
	return *c
}

// ClaimGuestLink implements POST /guest/claim.
func (s *Server) ClaimGuestLink(ctx context.Context, req apigen.ClaimGuestLinkRequestObject) (apigen.ClaimGuestLinkResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return apigen.ClaimGuestLink429ApplicationProblemPlusJSONResponse{
			TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(errGuestAttempts)}, nil
	}
	client, _ := netip.ParseAddr(c.Address)
	v, claim, err := s.Connections.ClaimGuest(ctx, req.Body.Token, guestClaim(req.Body.Claim), client)
	switch {
	case errors.Is(err, connect.ErrShareNotFound):
		return apigen.ClaimGuestLink404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, connect.ErrGuestLinkUsed):
		return apigen.ClaimGuestLink409ApplicationProblemPlusJSONResponse{
			ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(errGuestLinkUsed)}, nil
	case err != nil:
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	out := apigen.GuestClaim{State: toAPIGuestState(v)}
	if claim != "" {
		out.Claim = &claim
	}
	return apigen.ClaimGuestLink200JSONResponse{Body: out, Headers: apigen.ClaimGuestLink200ResponseHeaders{CacheControl: &noStore}}, nil
}

// GetGuestState implements POST /guest/state.
func (s *Server) GetGuestState(ctx context.Context, req apigen.GetGuestStateRequestObject) (apigen.GetGuestStateResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	attempt, ok := s.Auth.Attempt(clientFrom(ctx))
	if !ok {
		return apigen.GetGuestState429ApplicationProblemPlusJSONResponse{
			TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(errGuestAttempts)}, nil
	}
	v, err := s.Connections.GuestState(ctx, req.Body.Token, guestClaim(req.Body.Claim))
	if errors.Is(err, connect.ErrShareNotFound) {
		return apigen.GetGuestState404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	return apigen.GetGuestState200JSONResponse{Body: toAPIGuestState(v), Headers: apigen.GetGuestState200ResponseHeaders{CacheControl: &noStore}}, nil
}

// CreateGuestTicket implements POST /guest/tickets.
func (s *Server) CreateGuestTicket(ctx context.Context, req apigen.CreateGuestTicketRequestObject) (apigen.CreateGuestTicketResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return apigen.CreateGuestTicket429ApplicationProblemPlusJSONResponse{
			TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(errGuestAttempts)}, nil
	}
	client, _ := netip.ParseAddr(c.Address)
	t, err := s.Connections.CreateGuestTicket(ctx, req.Body.Token, guestClaim(req.Body.Claim), client)
	switch {
	case errors.Is(err, connect.ErrShareNotFound):
		return apigen.CreateGuestTicket404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, connect.ErrGuestNotAdmitted):
		s.Auth.Succeeded(attempt, 0)
		return apigen.CreateGuestTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"GUEST_NOT_ADMITTED", "Wait for the person who invited you to let you in")}, nil
	case errors.Is(err, connect.ErrShareEnded):
		s.Auth.Succeeded(attempt, 0)
		return apigen.CreateGuestTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"SHARE_ENDED", "The invitation is no longer in force")}, nil
	case err != nil:
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	return apigen.CreateGuestTicket201JSONResponse{Body: apigen.ShareTicket{Ticket: t.Token, ExpiresAt: t.ExpiresAt},
		Headers: apigen.CreateGuestTicket201ResponseHeaders{CacheControl: &noStore}}, nil
}
