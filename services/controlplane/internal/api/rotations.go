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
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// Manual password rotation (ADR-0070).

// rotationsShown is how many rotations of an account are listed.
const rotationsShown = 20

func rotationInProgress() apigen.ConflictApplicationProblemPlusJSONResponse {
	return apigen.ConflictApplicationProblemPlusJSONResponse(newProblem(http.StatusConflict, "ROTATION_IN_PROGRESS",
		"A rotation of this password is in progress", "Wait until it ends; an uncertain rotation must be resolved first."))
}

func toAPIRotation(r inventory.Rotation) apigen.AccountRotation {
	out := apigen.AccountRotation{Id: r.ID, AccountId: r.Account, RequestedBy: r.RequestedBy,
		Status: apigen.AccountRotationStatus(r.Status), ConnectionId: r.Connection, CreatedAt: r.CreatedAt,
		StartedAt: r.StartedAt, EndedAt: r.EndedAt, ResolvedBy: r.ResolvedBy, ViaAccountId: r.Via}
	if r.Via != nil {
		out.CreateAccount = &r.Create
	}
	if r.Reason != "" {
		out.Reason = &r.Reason
	}
	return out
}

// ListAccountRotations implements GET /orgs/{orgId}/accounts/{accountId}/rotations.
func (s *Server) ListAccountRotations(ctx context.Context, req apigen.ListAccountRotationsRequestObject) (apigen.ListAccountRotationsResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, false)
	nf := apigen.ListAccountRotations404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListAccountRotations403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	rs, err := s.Inventory.ListRotations(ctx, req.OrgId, req.AccountId, rotationsShown)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case err != nil:
		return nil, err
	}
	out := apigen.AccountRotationList{Items: []apigen.AccountRotation{}}
	for _, r := range rs {
		out.Items = append(out.Items, toAPIRotation(r))
	}
	return apigen.ListAccountRotations200JSONResponse(out), nil
}

// RotateAccountPassword implements POST /orgs/{orgId}/accounts/{accountId}/rotations.
func (s *Server) RotateAccountPassword(ctx context.Context, req apigen.RotateAccountPasswordRequestObject) (apigen.RotateAccountPasswordResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.RotateAccountPassword404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.RotateAccountPassword403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Connections == nil || s.Vault == nil:
		return apigen.RotateAccountPassword503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("rotation without principal")
	}
	var o inventory.RotationOptions
	if req.Body != nil && req.Body.Length != nil {
		o.Length = *req.Body.Length
		if o.Length < inventory.MinPasswordLength || o.Length > inventory.MaxPasswordLength {
			return apigen.RotateAccountPassword400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
				"The length must be between 16 and 64.")}, nil
		}
	}
	if req.Body != nil && req.Body.ViaAccountId != nil {
		o.Via = *req.Body.ViaAccountId
		o.Create = req.Body.CreateAccount != nil && *req.Body.CreateAccount
		if o.Via == req.AccountId || o.Via == uuid.Nil {
			return apigen.RotateAccountPassword400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
				"via_account_id must be another account.")}, nil
		}
		// Account push is Secrets Autopilot's (ADR-0086).
		entitled := false
		if s.License != nil {
			st, err := s.License.State(ctx)
			if err != nil {
				return nil, err
			}
			entitled = st.Entitled(modules.SecretsAutopilot)
		}
		if !entitled {
			return apigen.RotateAccountPassword403ApplicationProblemPlusJSONResponse{
				ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(notEntitled())}, nil
		}
	} else if req.Body != nil && req.Body.CreateAccount != nil && *req.Body.CreateAccount {
		return apigen.RotateAccountPassword400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"create_account needs via_account_id.")}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	rt, err := s.Connections.BeginRotation(ctx, p.User, p.Session.ID, req.OrgId, req.AccountId, o, client)
	var denied *connect.DeniedError
	switch {
	case errors.Is(err, connect.ErrTargetNotFound), errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.As(err, &denied):
		return apigen.RotateAccountPassword403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ACCESS_DENIED", "Access denied",
				"Rotating a password signs in on the target: an access policy must allow you to connect to this account now."))}, nil
	case errors.Is(err, inventory.ErrRotationOpen):
		return apigen.RotateAccountPassword409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: rotationInProgress()}, nil
	case errors.Is(err, inventory.ErrPushVia):
		return apigen.RotateAccountPassword409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "PUSH_VIA_INVALID", "This account cannot push secrets",
				"Push through another active, privileged password or SSH key account of the same asset, with a stored secret."))}, nil
	case errors.Is(err, inventory.ErrNotRotatable):
		return apigen.RotateAccountPassword409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "NOT_ROTATABLE", "This secret cannot be rotated",
				"Only an active password or SSH key account of a Unix host, or password account of a Windows host, with a stored secret can be rotated here; database accounts rotate on a schedule."))}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable), errors.Is(err, connect.ErrRotationsUnavailable):
		s.Log.WarnContext(ctx, "beginning a rotation failed", "account", req.AccountId.String(), "error", err)
		return apigen.RotateAccountPassword503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.RotateAccountPassword201JSONResponse{
		Body:    apigen.AccountRotationStart{Rotation: toAPIRotation(rt.Rotation), Ticket: rt.Ticket.Token, ExpiresAt: rt.Ticket.ExpiresAt},
		Headers: apigen.RotateAccountPassword201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// ResolveAccountRotation implements POST /orgs/{orgId}/accounts/{accountId}/rotations/{rotationId}/resolve.
func (s *Server) ResolveAccountRotation(ctx context.Context, req apigen.ResolveAccountRotationRequestObject) (apigen.ResolveAccountRotationResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.ResolveAccountRotation404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ResolveAccountRotation403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Vault == nil:
		return apigen.ResolveAccountRotation503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case req.Body == nil || !req.Body.Password.Valid():
		return apigen.ResolveAccountRotation400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"password must be new or old.")}, nil
	}
	r, err := s.Inventory.ResolveRotation(ctx, s.Vault, req.OrgId, req.AccountId, req.RotationId, c.user.ID,
		req.Body.Password == apigen.AccountRotationResolvePasswordNew)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrRotationState):
		return apigen.ResolveAccountRotation409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ROTATION_STATE",
			"Only an uncertain rotation is resolved")}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		return apigen.ResolveAccountRotation503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.ResolveAccountRotation200JSONResponse(toAPIRotation(r)), nil
}
