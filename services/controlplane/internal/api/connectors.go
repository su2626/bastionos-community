// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Site connectors (ADR-0042).

func toAPIConnector(c inventory.Connector) apigen.Connector {
	out := apigen.Connector{Id: c.ID, OrgId: c.OrgID, Name: c.Name, Description: c.Description,
		Status: apigen.OrganizationStatus(c.Status), Connected: c.Connected(time.Now()), Zones: c.Zones,
		SeenAt: c.SeenAt, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
	if c.HostKey != "" {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey)); err == nil {
			fp := ssh.FingerprintSHA256(key)
			out.HostKeyFingerprint = &fp
		}
	}
	if c.SeenAddress != "" {
		out.SeenAddress = &c.SeenAddress
	}
	if c.SeenInstance != "" {
		out.SeenInstance = &c.SeenInstance
	}
	return out
}

// ListConnectors implements GET /orgs/{orgId}/connectors.
func (s *Server) ListConnectors(ctx context.Context, req apigen.ListConnectorsRequestObject) (apigen.ListConnectorsResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListConnectors404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListConnectors403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListConnectors400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	items, next, err := s.Inventory.ListConnectors(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListConnectors400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid filter.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.ConnectorPage{Items: []apigen.Connector{}}
	for _, c := range items {
		out.Items = append(out.Items, toAPIConnector(c))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListConnectors200JSONResponse(out), nil
}

// CreateConnector implements POST /orgs/{orgId}/connectors. The answer
// holds the token, so it is never kept for an idempotent replay.
func (s *Server) CreateConnector(ctx context.Context, req apigen.CreateConnectorRequestObject) (apigen.CreateConnectorResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateConnector404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateConnector403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	c, token, err := s.Inventory.CreateConnector(ctx, req.OrgId, req.Body.Name, deref(req.Body.Description))
	switch {
	case errors.Is(err, iam.ErrConflict):
		return apigen.CreateConnector409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CONNECTOR_NAME_TAKEN", "Connector name already in use")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateConnector400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name or description.")}, nil
	case err != nil:
		return nil, err
	}
	location := BasePath + "/orgs/" + req.OrgId.String() + "/connectors/" + c.ID.String()
	return apigen.CreateConnector201JSONResponse{
		Body:    apigen.ConnectorWithToken{Connector: toAPIConnector(c), Token: token},
		Headers: apigen.CreateConnector201ResponseHeaders{Location: &location},
	}, nil
}

// GetConnector implements GET /orgs/{orgId}/connectors/{connectorId}.
func (s *Server) GetConnector(ctx context.Context, req apigen.GetConnectorRequestObject) (apigen.GetConnectorResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetConnector404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetConnector403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	c, err := s.Inventory.GetConnector(ctx, req.OrgId, req.ConnectorId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetConnector200JSONResponse(toAPIConnector(c)), nil
}

// UpdateConnector implements PATCH /orgs/{orgId}/connectors/{connectorId}.
func (s *Server) UpdateConnector(ctx context.Context, req apigen.UpdateConnectorRequestObject) (apigen.UpdateConnectorResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.UpdateConnector404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateConnector403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := inventory.ConnectorUpdate{Name: req.Body.Name, Description: req.Body.Description, ForgetHostKey: deref(req.Body.ForgetHostKey)}
	if req.Body.Status != nil {
		v := string(*req.Body.Status)
		up.Status = &v
	}
	c, err := s.Inventory.UpdateConnector(ctx, req.OrgId, req.ConnectorId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateConnector409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CONNECTOR_NAME_TAKEN", "Connector name already in use")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateConnector400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name, description or status.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateConnector200JSONResponse(toAPIConnector(c)), nil
}

// DeleteConnector implements DELETE /orgs/{orgId}/connectors/{connectorId}.
func (s *Server) DeleteConnector(ctx context.Context, req apigen.DeleteConnectorRequestObject) (apigen.DeleteConnectorResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.DeleteConnector404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteConnector403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteConnector(ctx, req.OrgId, req.ConnectorId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrInUse):
		return apigen.DeleteConnector409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CONNECTOR_IN_USE", "The connector is used by a zone or by past connections")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteConnector204Response{}, nil
}

// NewConnectorToken implements POST /orgs/{orgId}/connectors/{connectorId}/token.
func (s *Server) NewConnectorToken(ctx context.Context, req apigen.NewConnectorTokenRequestObject) (apigen.NewConnectorTokenResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.NewConnectorToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.NewConnectorToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	token, err := s.Inventory.NewConnectorToken(ctx, req.OrgId, req.ConnectorId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.NewConnectorToken200JSONResponse{Token: token}, nil
}
