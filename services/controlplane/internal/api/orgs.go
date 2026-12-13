// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Problems shared by the resource handlers. A resource the caller may not
// see is reported as not found, never as forbidden, so its existence does
// not leak.
var (
	errForbidden = newProblem(http.StatusForbidden, "FORBIDDEN", "Forbidden", "")
	errNotFound  = newProblem(http.StatusNotFound, "NOT_FOUND", "Not found", "")
)

func toAPIOrg(o iam.Organization) apigen.Organization {
	return apigen.Organization{
		Id: o.ID, Slug: o.Slug, DisplayName: o.DisplayName, IsSystem: o.IsSystem,
		Status: apigen.OrganizationStatus(o.Status), SessionWatermark: o.SessionWatermark,
		GuestShares: apigen.GuestShares(o.GuestShares), CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt,
	}
}

// caller returns the authenticated user and their permissions in org and
// in the system organization.
type caller struct {
	user      iam.User
	inOrg     authz.Set
	installer authz.Set
	// missing is true when the organization does not exist: nobody sees
	// it, not even the installation administrator.
	missing bool
}

// caller returns the caller of an operation on organization org. The nil
// UUID names no organization: it is missing, so nobody sees it.
func (s *Server) caller(ctx context.Context, org uuid.UUID) (caller, error) {
	c, err := s.installationCaller(ctx)
	if err != nil || org == store.SystemOrgID {
		c.inOrg = c.installer
		return c, err
	}
	if org == uuid.Nil {
		c.missing = true
		return c, nil
	}
	if c.inOrg, err = s.Authz.Permissions(ctx, org, c.user); err != nil {
		return c, err
	}
	if _, err := s.IAM.GetOrganization(ctx, org); errors.Is(err, iam.ErrNotFound) {
		c.missing = true
	} else if err != nil {
		return c, err
	}
	return c, nil
}

// installationCaller returns the caller of an installation-wide operation
// (organizations, users): only its installation permissions count.
func (s *Server) installationCaller(ctx context.Context) (caller, error) {
	if s.Authz == nil || s.IAM == nil || s.Idempotency == nil || s.Audit == nil {
		return caller{}, errors.New("identity services not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return caller{}, errors.New("no principal on an authenticated operation")
	}
	c := caller{user: p.User}
	var err error
	c.installer, err = s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	return c, err
}

// may reports whether the caller holds orgPerm in the organization, or
// installPerm installation-wide.
func (c caller) may(orgPerm, installPerm authz.Permission) bool {
	return c.inOrg.Has(orgPerm) || c.installer.Has(installPerm)
}

// ListOrganizations implements GET /orgs: every organization for
// installation administrators and auditors, otherwise the caller's own.
func (s *Server) ListOrganizations(ctx context.Context, req apigen.ListOrganizationsRequestObject) (apigen.ListOrganizationsResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	status := ""
	if req.Params.Status != nil {
		status = string(*req.Params.Status)
	}
	page := apigen.OrganizationPage{Items: []apigen.Organization{}}
	if c.installer.Has(authz.InstallOrgsRead) {
		p := iam.Page{}
		if req.Params.Limit != nil {
			p.Limit = *req.Params.Limit
		}
		if req.Params.Cursor != nil {
			if p.After, err = iam.DecodeCursor(*req.Params.Cursor); err != nil {
				return apigen.ListOrganizations400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
					newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid cursor."))}, nil
			}
		}
		orgs, next, err := s.IAM.ListOrganizations(ctx, p, status)
		if err != nil {
			return nil, err
		}
		for _, o := range orgs {
			page.Items = append(page.Items, toAPIOrg(o))
		}
		if next != "" {
			page.NextCursor = &next
		}
		return apigen.ListOrganizations200JSONResponse(page), nil
	}
	// A member sees the active organizations they belong to: a short list,
	// returned in one page.
	ids, err := s.IAM.UserOrganizations(ctx, c.user.ID)
	if err != nil {
		return nil, err
	}
	for _, id := range relayOrgs(ctx, ids) {
		o, err := s.IAM.GetOrganization(ctx, id)
		if errors.Is(err, iam.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		if status == "" || o.Status == status {
			page.Items = append(page.Items, toAPIOrg(o))
		}
	}
	return apigen.ListOrganizations200JSONResponse(page), nil
}

// CreateOrganization implements POST /orgs (installation administrators).
func (s *Server) CreateOrganization(ctx context.Context, req apigen.CreateOrganizationRequestObject) (apigen.CreateOrganizationResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallOrgsWrite) {
		return apigen.CreateOrganization403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	key := ""
	if req.Params.IdempotencyKey != nil {
		key = *req.Params.IdempotencyKey
	}
	// Community has its one organization, made at installation (migration
	// 0082); creating others is the Enterprise build's (ADR-0113).
	closed, err := s.featureClosed(ctx, license.FeatureMultiOrg)
	if err != nil {
		return nil, err
	}
	if closed != nil {
		return rawCreateOrganization{problemResponse(*closed)}, nil
	}
	reqBody, _ := json.Marshal(req.Body)
	resp, _, err := s.Idempotency.Do(ctx, uuid.Nil, c.user.ID, "createOrganization", key, reqBody, func(ctx context.Context, tx pgx.Tx) (idempotency.Response, error) {
		o, err := s.Organizations.CreateOrganizationTx(ctx, tx, req.Body.Slug, req.Body.DisplayName)
		switch {
		case errors.Is(err, iam.ErrConflict):
			return problemResponse(newProblem(http.StatusConflict, "SLUG_TAKEN", "Slug already in use", "")), nil
		case errors.Is(err, iam.ErrInvalid):
			return problemResponse(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid slug or display name.")), nil
		case err != nil:
			return idempotency.Response{}, err
		}
		s.Log.Info("organization created", "org_id", o.ID, "slug", o.Slug, "by", c.user.ID)
		body, err := json.Marshal(toAPIOrg(o))
		return idempotency.Response{Status: http.StatusCreated, Body: body, Location: BasePath + "/orgs/" + o.ID.String()}, err
	})
	if errors.Is(err, idempotency.ErrKeyReused) {
		return rawCreateOrganization{problemResponse(newProblem(http.StatusConflict, "IDEMPOTENCY_KEY_REUSED",
			"Idempotency key reused", "This key was used for a different request."))}, nil
	} else if err != nil {
		return nil, err
	}
	return rawCreateOrganization{resp}, nil
}

func problemResponse(p apigen.Problem) idempotency.Response {
	body, _ := json.Marshal(p)
	return idempotency.Response{Status: p.Status, Body: body}
}

// rawCreateOrganization writes a recorded response as is, so a replay is
// byte-identical to the first answer.
type rawCreateOrganization struct{ idempotency.Response }

func (r rawCreateOrganization) VisitCreateOrganizationResponse(w http.ResponseWriter) error {
	ct := "application/json"
	if r.Status >= 400 {
		ct = "application/problem+json"
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Type", ct)
	if r.Location != "" {
		w.Header().Set("Location", r.Location)
	}
	w.WriteHeader(r.Status)
	_, err := w.Write(r.Body)
	return err
}

// GetOrganization implements GET /orgs/{orgId}.
func (s *Server) GetOrganization(ctx context.Context, req apigen.GetOrganizationRequestObject) (apigen.GetOrganizationResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	notFound := apigen.GetOrganization404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}
	if !c.may(authz.OrgRead, authz.InstallOrgsRead) {
		return notFound, nil
	}
	o, err := s.IAM.GetOrganization(ctx, req.OrgId)
	if errors.Is(err, iam.ErrNotFound) {
		return notFound, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetOrganization200JSONResponse(toAPIOrg(o)), nil
}

// UpdateOrganization implements PATCH /orgs/{orgId}. Organization
// administrators may rename their organization; only installation
// administrators change its status.
func (s *Server) UpdateOrganization(ctx context.Context, req apigen.UpdateOrganizationRequestObject) (apigen.UpdateOrganizationResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.may(authz.OrgRead, authz.InstallOrgsRead) {
		return apigen.UpdateOrganization404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	}
	allowed := c.may(authz.OrgUpdate, authz.InstallOrgsWrite)
	if req.Body.Status != nil {
		allowed = allowed && c.installer.Has(authz.InstallOrgsWrite)
	}
	if !allowed {
		return apigen.UpdateOrganization403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	up := iam.OrganizationUpdate{DisplayName: req.Body.DisplayName, SessionWatermark: req.Body.SessionWatermark}
	if g := req.Body.GuestShares; g != nil {
		v := string(*g)
		up.GuestShares = &v
	}
	if req.Body.Status != nil {
		st := string(*req.Body.Status)
		up.Status = &st
	}
	o, err := s.IAM.UpdateOrganization(ctx, req.OrgId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return apigen.UpdateOrganization404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	case errors.Is(err, iam.ErrSystemOrganization):
		return apigen.UpdateOrganization409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "SYSTEM_ORGANIZATION", "The system organization cannot be disabled", ""))}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateOrganization400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", ""))}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("organization updated", "org_id", o.ID, "by", c.user.ID)
	return apigen.UpdateOrganization200JSONResponse(toAPIOrg(o)), nil
}

// OrganizationCreator creates an organization within tx, a system-scope
// transaction (ADR-0113).
type OrganizationCreator interface {
	CreateOrganizationTx(ctx context.Context, tx pgx.Tx, slug, displayName string) (iam.Organization, error)
}
