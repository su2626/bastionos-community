// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Zones and their jump hosts (EP-SSH-09, ADR-0040).

var errJumpInvalidProblem = newProblem(http.StatusBadRequest, "JUMP_INVALID", "This account cannot be a jump account",
	"A jump account is an account of an asset reached with SSH that is in no zone, and an asset that is a zone's jump host cannot be in a zone.")

func jumpInvalid() apigen.BadRequestApplicationProblemPlusJSONResponse {
	return apigen.BadRequestApplicationProblemPlusJSONResponse(errJumpInvalidProblem)
}

func toAPIZone(z inventory.Zone) apigen.Zone {
	out := apigen.Zone{Id: z.ID, OrgId: z.OrgID, Name: z.Name, Description: z.Description, Assets: z.Assets,
		CreatedAt: z.CreatedAt, UpdatedAt: z.UpdatedAt}
	if z.ConnectorID != uuid.Nil {
		out.ConnectorId, out.ConnectorName = &z.ConnectorID, &z.ConnectorName
	} else {
		out.JumpAccountId, out.JumpAssetId, out.JumpAssetName, out.JumpUsername = &z.JumpAccountID, &z.JumpAssetID, &z.JumpAssetName, &z.JumpUsername
	}
	return out
}

type rawCreateZone struct{ idempotency.Response }

func (r rawCreateZone) VisitCreateZoneResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// ListZones implements GET /orgs/{orgId}/zones.
func (s *Server) ListZones(ctx context.Context, req apigen.ListZonesRequestObject) (apigen.ListZonesResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListZones404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListZones403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListZones400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	zones, next, err := s.Inventory.ListZones(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListZones400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid filter.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.ZonePage{Items: []apigen.Zone{}}
	for _, z := range zones {
		out.Items = append(out.Items, toAPIZone(z))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListZones200JSONResponse(out), nil
}

// CreateZone implements POST /orgs/{orgId}/zones.
func (s *Server) CreateZone(ctx context.Context, req apigen.CreateZoneRequestObject) (apigen.CreateZoneResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateZone404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateZone403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createZone", req.Params.IdempotencyKey, req.Body,
		"ZONE_NAME_TAKEN", "Zone name already in use", "Invalid name or description, or not exactly one of a jump account and a connector.",
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			z, err := inventory.CreateZoneTx(ctx, tx, req.OrgId, inventory.ZoneCreate{Name: req.Body.Name,
				Description: deref(req.Body.Description), JumpAccount: deref(req.Body.JumpAccountId), Connector: deref(req.Body.ConnectorId)})
			return toAPIZone(z), BasePath + "/orgs/" + req.OrgId.String() + "/zones/" + z.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateZone{resp}, nil
}

// GetZone implements GET /orgs/{orgId}/zones/{zoneId}.
func (s *Server) GetZone(ctx context.Context, req apigen.GetZoneRequestObject) (apigen.GetZoneResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetZone404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetZone403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	z, err := s.Inventory.GetZone(ctx, req.OrgId, req.ZoneId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetZone200JSONResponse(toAPIZone(z)), nil
}

// UpdateZone implements PATCH /orgs/{orgId}/zones/{zoneId}.
func (s *Server) UpdateZone(ctx context.Context, req apigen.UpdateZoneRequestObject) (apigen.UpdateZoneResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.UpdateZone404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateZone403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	z, err := s.Inventory.UpdateZone(ctx, req.OrgId, req.ZoneId, inventory.ZoneUpdate{Name: req.Body.Name,
		Description: req.Body.Description, JumpAccount: req.Body.JumpAccountId, Connector: req.Body.ConnectorId})
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateZone409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ZONE_NAME_TAKEN", "Zone name already in use")}, nil
	case errors.Is(err, inventory.ErrJumpInvalid):
		return apigen.UpdateZone400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: jumpInvalid()}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateZone400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name or description.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateZone200JSONResponse(toAPIZone(z)), nil
}

// DeleteZone implements DELETE /orgs/{orgId}/zones/{zoneId}.
func (s *Server) DeleteZone(ctx context.Context, req apigen.DeleteZoneRequestObject) (apigen.DeleteZoneResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.DeleteZone404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteZone403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteZone(ctx, req.OrgId, req.ZoneId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrNotEmpty):
		return apigen.DeleteZone409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ZONE_NOT_EMPTY", "The zone still has assets")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteZone204Response{}, nil
}
