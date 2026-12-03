// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

// Access relays (ADR-0043). They are read like the rest of the
// infrastructure (assets:read: every member holds organization:read).
// Declaring where the central BastionOS dials out to is an act on the
// organization itself: it needs the right to change it.

func toAPIRelay(r inventory.Relay) apigen.Relay {
	out := apigen.Relay{Id: r.ID, OrgId: r.OrgID, Name: r.Name, Description: r.Description,
		Status: apigen.OrganizationStatus(r.Status), Address: r.Address, HostKey: r.HostKey, Connected: r.Connected(),
		Connections: r.Connections(), Links: []apigen.RelayLink{}, KeyMismatchAt: r.KeyMismatchAt,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if r.PublicName != "" {
		name, uri := r.PublicName, sso.RelayRedirectURI(r.PublicName)
		out.PublicName, out.SsoRedirectUri = &name, &uri
	}
	for _, l := range r.Links {
		out.Links = append(out.Links, apigen.RelayLink{Instance: l.Instance, SeenAt: l.SeenAt, Connections: l.Connections})
	}
	return out
}

// ListRelays implements GET /orgs/{orgId}/relays.
func (s *Server) ListRelays(ctx context.Context, req apigen.ListRelaysRequestObject) (apigen.ListRelaysResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListRelays404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListRelays403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListRelays400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	items, next, err := s.Inventory.ListRelays(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListRelays400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid filter.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.RelayPage{Items: []apigen.Relay{}}
	for _, r := range items {
		out.Items = append(out.Items, toAPIRelay(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListRelays200JSONResponse(out), nil
}

// CreateRelay implements POST /orgs/{orgId}/relays.
func (s *Server) CreateRelay(ctx context.Context, req apigen.CreateRelayRequestObject) (apigen.CreateRelayResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.OrgUpdate, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateRelay404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateRelay403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r, err := s.Inventory.CreateRelay(ctx, req.OrgId, inventory.RelayInput{Name: req.Body.Name, Description: deref(req.Body.Description),
		Address: req.Body.Address, HostKey: req.Body.HostKey, PublicName: deref(req.Body.PublicName)})
	switch {
	case errors.Is(err, inventory.ErrRelayKeyTaken):
		return apigen.CreateRelay409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("RELAY_KEY_TAKEN", "Another relay already has this key")}, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.CreateRelay409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("RELAY_NAME_TAKEN", "Relay name already in use")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateRelay400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name, description, address (host:port) or host key fingerprint (SHA256:...).")}, nil
	case err != nil:
		return nil, err
	}
	location := BasePath + "/orgs/" + req.OrgId.String() + "/relays/" + r.ID.String()
	return apigen.CreateRelay201JSONResponse{Body: toAPIRelay(r), Headers: apigen.CreateRelay201ResponseHeaders{Location: &location}}, nil
}

// GetRelay implements GET /orgs/{orgId}/relays/{relayId}.
func (s *Server) GetRelay(ctx context.Context, req apigen.GetRelayRequestObject) (apigen.GetRelayResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetRelay404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetRelay403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r, err := s.Inventory.GetRelay(ctx, req.OrgId, req.RelayId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetRelay200JSONResponse(toAPIRelay(r)), nil
}

// UpdateRelay implements PATCH /orgs/{orgId}/relays/{relayId}.
func (s *Server) UpdateRelay(ctx context.Context, req apigen.UpdateRelayRequestObject) (apigen.UpdateRelayResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.OrgUpdate, true)
	nf := apigen.UpdateRelay404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateRelay403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := inventory.RelayUpdate{Name: req.Body.Name, Description: req.Body.Description, Address: req.Body.Address, HostKey: req.Body.HostKey,
		PublicName: req.Body.PublicName}
	if req.Body.Status != nil {
		v := string(*req.Body.Status)
		up.Status = &v
	}
	r, err := s.Inventory.UpdateRelay(ctx, req.OrgId, req.RelayId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrRelayKeyTaken):
		return apigen.UpdateRelay409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("RELAY_KEY_TAKEN", "Another relay already has this key")}, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateRelay409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("RELAY_NAME_TAKEN", "Relay name already in use")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateRelay400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name, description, status, address (host:port) or host key fingerprint (SHA256:...).")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateRelay200JSONResponse(toAPIRelay(r)), nil
}

// DeleteRelay implements DELETE /orgs/{orgId}/relays/{relayId}.
func (s *Server) DeleteRelay(ctx context.Context, req apigen.DeleteRelayRequestObject) (apigen.DeleteRelayResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.OrgUpdate, true)
	nf := apigen.DeleteRelay404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteRelay403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteRelay(ctx, req.OrgId, req.RelayId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrInUse):
		return apigen.DeleteRelay409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("RELAY_IN_USE", "The relay is referred to by past sessions")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteRelay204Response{}, nil
}
