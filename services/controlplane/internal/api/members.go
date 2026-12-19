// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
)

// Shared problem bodies of the identity endpoints.
func notFound() apigen.NotFoundApplicationProblemPlusJSONResponse {
	return apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)
}

func forbidden() apigen.ForbiddenApplicationProblemPlusJSONResponse {
	return apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)
}

func badRequest(detail string) apigen.BadRequestApplicationProblemPlusJSONResponse {
	return apigen.BadRequestApplicationProblemPlusJSONResponse(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", detail))
}

func conflict(code, title string) apigen.ConflictApplicationProblemPlusJSONResponse {
	return apigen.ConflictApplicationProblemPlusJSONResponse(newProblem(http.StatusConflict, code, title, ""))
}

var errLastAdminProblem = newProblem(http.StatusConflict, "LAST_ADMIN",
	"The installation must keep an administrator", "This is the last active user bound to org_admin in the system organization.")

func toAPIUser(u iam.User) apigen.User {
	out := apigen.User{
		Id: u.ID, Username: u.Username, DisplayName: u.DisplayName,
		Status: apigen.OrganizationStatus(u.Status), CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
	if u.Email != "" {
		email := u.Email
		out.Email = &email
	}
	return out
}

// toAPIMember is toAPIUser with what the membership says.
func toAPIMember(u iam.User) apigen.User {
	out := toAPIUser(u)
	external := u.External
	out.External = &external
	return out
}

// page converts the paging parameters; ok is false for a bad cursor.
func page(limit *int, cursor *string) (p iam.Page, ok bool) {
	if limit != nil {
		p.Limit = *limit
	}
	if cursor != nil {
		var err error
		if p.After, err = iam.DecodeCursor(*cursor); err != nil {
			return p, false
		}
	}
	return p, true
}

func statusFilter(s *apigen.OrganizationStatus) string {
	if s == nil {
		return ""
	}
	return string(*s)
}

// writeRaw writes a recorded creation response as is, so a replay is
// byte-identical to the first answer.
func writeRaw(w http.ResponseWriter, r idempotency.Response) error {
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

type rawCreateMember struct{ idempotency.Response }

func (r rawCreateMember) VisitCreateMemberResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// ListMembers implements GET /orgs/{orgId}/members.
func (s *Server) ListMembers(ctx context.Context, req apigen.ListMembersRequestObject) (apigen.ListMembersResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListMembers404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.MembersRead, authz.InstallUsersRead) {
		return apigen.ListMembers403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListMembers400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	users, next, err := s.IAM.ListMembers(ctx, req.OrgId, p, statusFilter(req.Params.Status), deref(req.Params.Q))
	if err != nil {
		return nil, err
	}
	out := apigen.UserPage{Items: []apigen.User{}}
	for _, u := range users {
		out.Items = append(out.Items, toAPIMember(u))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListMembers200JSONResponse(out), nil
}

// CreateMember implements POST /orgs/{orgId}/members.
func (s *Server) CreateMember(ctx context.Context, req apigen.CreateMemberRequestObject) (apigen.CreateMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.CreateMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.MembersWrite, authz.InstallUsersWrite) {
		return apigen.CreateMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	key := ""
	if req.Params.IdempotencyKey != nil {
		key = *req.Params.IdempotencyKey
	}
	reqBody, _ := json.Marshal(req.Body)
	resp, _, err := s.Idempotency.Do(ctx, req.OrgId, c.user.ID, "createMember", key, reqBody, func(ctx context.Context, tx pgx.Tx) (idempotency.Response, error) {
		create := iam.UserCreate{Username: req.Body.Username, DisplayName: req.Body.DisplayName}
		if req.Body.Email != nil {
			create.Email = *req.Body.Email
		}
		u, err := iam.CreateMemberTx(ctx, tx, req.OrgId, create)
		switch {
		case errors.Is(err, iam.ErrConflict):
			return problemResponse(newProblem(http.StatusConflict, "USERNAME_TAKEN", "Username already in use", "")), nil
		case errors.Is(err, iam.ErrInvalid):
			return problemResponse(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid username, display name or e-mail.")), nil
		case errors.Is(err, iam.ErrNotFound):
			// An installation administrator sees every organization ID,
			// including ones that do not exist.
			return problemResponse(errNotFound), nil
		case err != nil:
			return idempotency.Response{}, err
		}
		body, err := json.Marshal(toAPIMember(u))
		return idempotency.Response{Status: http.StatusCreated, Body: body,
			Location: BasePath + "/orgs/" + req.OrgId.String() + "/members/" + u.ID.String()}, err
	})
	if errors.Is(err, idempotency.ErrKeyReused) {
		return rawCreateMember{problemResponse(newProblem(http.StatusConflict, "IDEMPOTENCY_KEY_REUSED",
			"Idempotency key reused", "This key was used for a different request."))}, nil
	} else if err != nil {
		return nil, err
	}
	return rawCreateMember{resp}, nil
}

// GetMember implements GET /orgs/{orgId}/members/{userId}.
func (s *Server) GetMember(ctx context.Context, req apigen.GetMemberRequestObject) (apigen.GetMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.GetMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.MembersRead, authz.InstallUsersRead) {
		return apigen.GetMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	u, err := s.IAM.GetMember(ctx, req.OrgId, req.UserId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetMember200JSONResponse(toAPIMember(u)), nil
}

// AddMember implements PUT /orgs/{orgId}/members/{userId}: installation
// administrators only, since it reaches users of other organizations.
func (s *Server) AddMember(ctx context.Context, req apigen.AddMemberRequestObject) (apigen.AddMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.AddMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.installer.Has(authz.InstallUsersWrite) {
		return apigen.AddMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.IAM.AddMember(ctx, req.OrgId, req.UserId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.AddMember204Response{}, nil
}

// RemoveMember implements DELETE /orgs/{orgId}/members/{userId}.
func (s *Server) RemoveMember(ctx context.Context, req apigen.RemoveMemberRequestObject) (apigen.RemoveMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.RemoveMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.MembersWrite, authz.InstallUsersWrite) {
		return apigen.RemoveMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if denied, err := s.roleMemberDenied(ctx, c, req.OrgId, req.UserId); err != nil {
		return nil, err
	} else if denied {
		return apigen.RemoveMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.IAM.RemoveMember(ctx, req.OrgId, req.UserId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrLastAdmin):
		return apigen.RemoveMember409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(errLastAdminProblem)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.RemoveMember204Response{}, nil
}

// roleMemberDenied reports whether the caller is refused a change to a
// member who holds a role: their password or their membership. That needs
// roles:write on top of members:write (ADR-0045), so that members:write,
// which a custom role may hold, is not a way to take over an
// administrator's account.
func (s *Server) roleMemberDenied(ctx context.Context, c caller, org, user uuid.UUID) (bool, error) {
	if c.may(authz.RolesWrite, authz.InstallOrgsWrite) || c.installer.Has(authz.InstallUsersWrite) {
		return false, nil
	}
	return s.Authz.HoldsRoleIn(ctx, org, user)
}

// passwordRejected tells which rule of the password policy failed.
func passwordRejected(err error) (string, bool) {
	for _, e := range []error{auth.ErrPasswordTooShort, auth.ErrPasswordTooLong, auth.ErrPasswordEncoding,
		auth.ErrPasswordUsername, auth.ErrPasswordCommon} {
		if errors.Is(err, e) {
			return e.Error(), true
		}
	}
	return "", false
}

// SetMemberPassword implements PUT /orgs/{orgId}/members/{userId}/password.
func (s *Server) SetMemberPassword(ctx context.Context, req apigen.SetMemberPasswordRequestObject) (apigen.SetMemberPasswordResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.SetMemberPassword404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	denied := apigen.SetMemberPassword403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}
	if !c.may(authz.MembersWrite, authz.InstallUsersWrite) {
		return denied, nil
	}
	u, err := s.IAM.GetMember(ctx, req.OrgId, req.UserId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	if refused, err := s.roleMemberDenied(ctx, c, req.OrgId, u.ID); err != nil {
		return nil, err
	} else if refused {
		return denied, nil
	}
	// A user is global to the installation: an organization administrator
	// may only set the password of a user who belongs to their
	// organization alone, counting disabled organizations too.
	if !c.installer.Has(authz.InstallUsersWrite) {
		other, err := s.IAM.InOtherOrganization(ctx, u.ID, req.OrgId)
		if err != nil {
			return nil, err
		}
		if other {
			return denied, nil
		}
	}
	if req.Body.Password == nil {
		return apigen.SetMemberPassword400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A password is required.")}, nil
	}
	err = s.Auth.SetPassword(ctx, u, *req.Body.Password)
	if why, ok := passwordRejected(err); ok {
		return apigen.SetMemberPassword400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "PASSWORD_REJECTED", "Password rejected", "The "+why+"."))}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.SetMemberPassword204Response{}, nil
}

// SetMemberExternal implements PUT /orgs/{orgId}/members/{userId}/external
// (ADR-0043).
func (s *Server) SetMemberExternal(ctx context.Context, req apigen.SetMemberExternalRequestObject) (apigen.SetMemberExternalResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.SetMemberExternal404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	// Marking decides whether the roles of the member's groups reach them:
	// it needs roles:write on top of members:write (ADR-0045), as changing
	// a role-holder's membership does.
	if !c.may(authz.MembersWrite, authz.InstallUsersWrite) ||
		(!c.may(authz.RolesWrite, authz.InstallOrgsWrite) && !c.installer.Has(authz.InstallUsersWrite)) {
		return apigen.SetMemberExternal403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	// No longer external, the member receives the roles of their groups:
	// that grant is not open to API tokens (ADR-0141).
	if !req.Body.External && withToken(ctx) {
		return apigen.SetMemberExternal403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: browserOnlyForbidden()}, nil
	}
	u, err := s.IAM.SetMemberExternal(ctx, req.OrgId, req.UserId, req.Body.External)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetMemberExternal400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Members of the system organization administer the installation and cannot be external."))}, nil
	case errors.Is(err, iam.ErrHoldsRole):
		return apigen.SetMemberExternal409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "MEMBER_HOLDS_ROLE", "The member holds a role", "An external member holds no role: remove the member's roles first."))}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("member external", "org_id", req.OrgId, "user_id", req.UserId, "external", req.Body.External, "by", c.user.ID)
	return apigen.SetMemberExternal200JSONResponse(toAPIMember(u)), nil
}
