// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// Launches of the BastionOS client (ADR-0130): the console asks for a code
// for an account, the client installed on the user's computer redeems it
// with the bastion and opens the program the user chose.

// sessionAuthenticator reads an open console session by its ID, from
// inside (not through an access relay): auth.Service.
type sessionAuthenticator interface {
	AuthenticateSession(ctx context.Context, id uuid.UUID) (auth.Principal, error)
}

// CreateLaunchCode implements POST /orgs/{orgId}/launch-codes.
func (s *Server) CreateLaunchCode(ctx context.Context, req apigen.CreateLaunchCodeRequestObject) (apigen.CreateLaunchCodeResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("launch code without principal")
	}
	if req.Body == nil {
		return apigen.CreateLaunchCode400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	if !req.Body.Kind.Valid() {
		return apigen.CreateLaunchCode400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("The kind must be ssh, sftp, rdp, vnc or database.")}, nil
	}
	if p.Session.RelayID != nil {
		// Through an access relay, the console is outside: the programs of
		// the computer would reach gateways that are not published there.
		return apigen.CreateLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "RELAY_REFUSED", "Not through a relay", "The BastionOS client opens programs from inside only."))}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	l, err := s.Connections.CreateLaunchCode(ctx, p.User, p.Session.ID, req.OrgId, req.Body.Account, req.Body.Asset, string(req.Body.Kind), client)
	var denied *connect.DeniedError
	var waiting *connect.ConfirmationError
	switch {
	case errors.As(err, &waiting):
		return apigen.CreateLaunchCode409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: confirmationRequired(waiting)}, nil
	case errors.Is(err, connect.ErrTargetNotFound):
		return apigen.CreateLaunchCode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, connect.ErrNotLaunchable):
		return apigen.CreateLaunchCode409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NOT_LAUNCHABLE",
			"The asset offers no protocol a program of this kind opens")}, nil
	case errors.As(err, &denied) && denied.Reason == panicmode.ReasonAssetFrozen:
		return apigen.CreateLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ASSET_FROZEN", "Asset frozen", assetFrozenDetail))}, nil
	case errors.As(err, &denied):
		return apigen.CreateLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ACCESS_DENIED", "Access denied", "No access policy allows this on this account now."))}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateLaunchCode201JSONResponse{
		Body: apigen.LaunchCode{Code: l.Code, Kind: apigen.LaunchKind(l.Kind), Protocol: l.Protocol,
			AssetName: l.AssetName, AccountUsername: l.Username, ExpiresAt: l.ExpiresAt},
		Headers: apigen.CreateLaunchCode201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// RedeemLaunchCode implements POST /launch-codes/redeem.
func (s *Server) RedeemLaunchCode(ctx context.Context, req apigen.RedeemLaunchCodeRequestObject) (apigen.RedeemLaunchCodeResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	sessions, ok := s.Auth.(sessionAuthenticator)
	if !ok {
		return nil, errors.New("launch codes need console sessions")
	}
	unauthenticated := apigen.RedeemLaunchCode401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: apigen.UnauthorizedApplicationProblemPlusJSONResponse(
		newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid launch code", "The code is unknown, used or expired, or its console session ended: open the account again from the console."))}
	if req.Body == nil {
		return apigen.RedeemLaunchCode400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	attempt, ok := s.Auth.Attempt(clientFrom(ctx))
	if !ok {
		return apigen.RedeemLaunchCode429ApplicationProblemPlusJSONResponse{
			TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(errGuestAttempts)}, nil
	}
	c, err := s.Connections.RedeemLaunchCode(ctx, req.Body.Code)
	switch {
	case errors.Is(err, connect.ErrLaunchCodeInvalid):
		return unauthenticated, nil
	case err != nil:
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	// The session that asked: still open, with its second factor, from
	// inside.
	p, err := sessions.AuthenticateSession(ctx, c.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return unauthenticated, nil
	case err != nil:
		return nil, err
	case p.MFA != auth.MFAComplete || p.User.ID != c.User:
		return unauthenticated, nil
	}
	out := apigen.Launch{Kind: apigen.LaunchKind(c.Kind), User: p.User.Username, AssetName: c.AssetName, AccountUsername: c.Username}
	// A confirmation by a reviewer (ADR-0138) was asked for when the code
	// was made; the program redeeming it cannot wait for another.
	if c.Confirmed {
		ctx = connect.WithConfirmed(ctx)
	} else {
		ctx = connect.WithoutWaiting(ctx)
	}
	var denied *connect.DeniedError
	if c.Kind == connect.LaunchDatabase {
		// The shortest token: a database client opens several connections
		// while the user works, each redeeming it.
		t, err := s.Connections.IssueDatabaseToken(ctx, p.User, c.Session, c.Org, c.Username, c.AssetName, "", connect.DatabaseTokenMin, c.Client)
		if err == nil {
			db := s.toAPIDatabaseToken(p.User.Username, t)
			out.Protocol, out.Port, out.Username, out.Password, out.Host, out.ExpiresAt = db.Protocol, db.Gateway.Port, db.UserName, db.Token, db.Gateway.Host, t.ExpiresAt
		}
		switch {
		case errors.As(err, &denied) && denied.Reason == connect.ReasonMaskedWorkbenchOnly:
			return apigen.RedeemLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
				newProblem(http.StatusForbidden, "MASKED_WORKBENCH_ONLY", "Masked account",
					"Masking policies apply to this account: open it in the SQL workbench of the console, which masks the results."))}, nil
		case errors.Is(err, connect.ErrNotDatabase), errors.Is(err, connect.ErrOracleService):
			return apigen.RedeemLaunchCode409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NOT_LAUNCHABLE",
				"The asset offers no protocol a program of this kind opens")}, nil
		}
		return s.launchResult(out, err)
	}
	t, err := s.Connections.IssueNativeTicket(ctx, p.User, c.Session, c.Org, c.Username, c.AssetName, c.Kind, c.Client)
	if err == nil {
		out.Protocol, out.Username, out.ExpiresAt = connect.TicketProtocol(t.Mode), t.Token, t.ExpiresAt
		out.Port = s.SSHPublicPort
		if out.Port == 0 {
			out.Port = 22
		}
		if connect.IsDesktop(t.Mode) {
			out.Port = s.RDPPublicPort
			if out.Port == 0 {
				out.Port = 3389
			}
		}
		if s.SSHPublicHost != "" {
			host := s.SSHPublicHost
			out.Host = &host
		}
	}
	return s.launchResult(out, err)
}

// launchResult answers a redemption with out, or the refusal err says.
func (s *Server) launchResult(out apigen.Launch, err error) (apigen.RedeemLaunchCodeResponseObject, error) {
	var denied *connect.DeniedError
	switch {
	case errors.Is(err, connect.ErrTargetNotFound):
		return apigen.RedeemLaunchCode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.As(err, &denied) && denied.Reason == panicmode.ReasonAssetFrozen:
		return apigen.RedeemLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ASSET_FROZEN", "Asset frozen", assetFrozenDetail))}, nil
	case errors.As(err, &denied):
		return apigen.RedeemLaunchCode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ACCESS_DENIED", "Access denied", "No access policy allows this on this account now."))}, nil
	case err != nil:
		return nil, err
	}
	return apigen.RedeemLaunchCode200JSONResponse{Body: out, Headers: apigen.RedeemLaunchCode200ResponseHeaders{CacheControl: &noStore}}, nil
}
