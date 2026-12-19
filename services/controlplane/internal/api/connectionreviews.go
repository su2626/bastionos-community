// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Connections confirmed by a reviewer (ADR-0138). As for command reviews,
// the lists of what to confirm and of one's own need no permission; the
// whole list needs sessions:read, within the caller's supervision scope.

func toAPIConnectionReview(r connect.ConnReview) apigen.ConnectionReview {
	out := apigen.ConnectionReview{Id: r.ID, UserId: r.User, Username: r.Username, AccountId: r.Account, AccountUsername: r.AccountName,
		AssetName: r.AssetName, Protocol: r.Protocol, ClientAddress: r.Client, PolicyIds: r.Policies, ReviewUsers: r.ReviewUsers,
		ReviewGroups: r.ReviewGroups, Status: apigen.CommandReviewStatus(r.Status), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		DecidedAt: r.DecidedAt, DecidedBy: r.DecidedBy, Comment: r.Comment, UsedAt: r.UsedAt, MayDecide: r.MayDecide}
	for _, l := range []*[]apigen.UUID{&out.PolicyIds, &out.ReviewUsers, &out.ReviewGroups} {
		if *l == nil {
			*l = []apigen.UUID{}
		}
	}
	if r.DisplayName != "" {
		out.DisplayName = &r.DisplayName
	}
	if r.DecidedName != "" {
		out.DecidedByUsername = &r.DecidedName
	}
	return out
}

// confirmationRequired is the 409 that tells the console which
// confirmation a connection waits for.
func confirmationRequired(w *connect.ConfirmationError) apigen.ConflictApplicationProblemPlusJSONResponse {
	p := newProblem(http.StatusConflict, "CONFIRMATION_REQUIRED", "Confirmation required",
		"A reviewer must confirm this connection; ask again once it is approved.")
	p.ReviewId = &w.Review
	return apigen.ConflictApplicationProblemPlusJSONResponse(p)
}

// ListConnectionReviews implements GET /orgs/{orgId}/connection-reviews.
func (s *Server) ListConnectionReviews(ctx context.Context, req apigen.ListConnectionReviewsRequestObject) (apigen.ListConnectionReviewsResponseObject, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListConnectionReviews404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	view := connect.ViewToReview
	if req.Params.View != nil {
		view = connect.ReviewView(*req.Params.View)
	}
	status := ""
	if req.Params.Status != nil {
		status = string(*req.Params.Status)
	}
	if (view != connect.ViewToReview && view != connect.ViewMine && view != connect.ViewAll) || !connect.ValidReviewStatus(status) {
		return apigen.ListConnectionReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown view or status.")}, nil
	}
	var within []uuid.UUID
	if view == connect.ViewAll {
		if !allowed {
			return apigen.ListConnectionReviews403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
		}
		scope, err := s.oversight(ctx, req.OrgId, c)
		if err != nil {
			return nil, err
		}
		within = scope.Within()
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListConnectionReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	reviews, next, err := s.Connections.ConnReviews(ctx, req.OrgId, c.user.ID, view, status, within, p)
	if err != nil {
		return nil, err
	}
	out := apigen.ConnectionReviewPage{Items: []apigen.ConnectionReview{}}
	for _, r := range reviews {
		out.Items = append(out.Items, toAPIConnectionReview(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	noStore := "no-store"
	return apigen.ListConnectionReviews200JSONResponse{Body: out, Headers: apigen.ListConnectionReviews200ResponseHeaders{CacheControl: &noStore}}, nil
}

// connReviewVisible reports whether the caller may see r: who asked, a
// reviewer it names, or who holds sessions:read over who asked.
func (s *Server) connReviewVisible(ctx context.Context, org uuid.UUID, c caller, allowed bool, r connect.ConnReview, groups []uuid.UUID) (bool, error) {
	if r.User == c.user.ID || r.Reviewer(c.user.ID, groups) {
		return true, nil
	}
	if !allowed {
		return false, nil
	}
	scope, err := s.oversight(ctx, org, c)
	return err == nil && scope.Covers(r.User), err
}

// GetConnectionReview implements GET /orgs/{orgId}/connection-reviews/{reviewId}.
func (s *Server) GetConnectionReview(ctx context.Context, req apigen.GetConnectionReviewRequestObject) (apigen.GetConnectionReviewResponseObject, error) {
	nf := apigen.GetConnectionReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	}
	r, groups, err := s.Connections.GetConnReview(ctx, req.OrgId, c.user.ID, req.ReviewId)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	if ok, err := s.connReviewVisible(ctx, req.OrgId, c, allowed, r, groups); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	noStore := "no-store"
	return apigen.GetConnectionReview200JSONResponse{Body: toAPIConnectionReview(r), Headers: apigen.GetConnectionReview200ResponseHeaders{CacheControl: &noStore}}, nil
}

func (s *Server) decideConnReview(ctx context.Context, org, review uuid.UUID, approve bool, comment string) (connect.ConnReview, decideOutcome, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, org, authz.SessionsRead, false)
	if err != nil {
		return connect.ConnReview{}, 0, err
	}
	if !visible {
		return connect.ConnReview{}, decideNotFound, nil
	}
	if !connect.ValidReviewComment(comment) {
		return connect.ConnReview{}, decideBad, nil
	}
	r, groups, err := s.Connections.GetConnReview(ctx, org, c.user.ID, review)
	if errors.Is(err, connect.ErrNotFound) {
		return connect.ConnReview{}, decideNotFound, nil
	} else if err != nil {
		return connect.ConnReview{}, 0, err
	}
	if ok, err := s.connReviewVisible(ctx, org, c, allowed, r, groups); err != nil {
		return connect.ConnReview{}, 0, err
	} else if !ok {
		return connect.ConnReview{}, decideNotFound, nil
	}
	out, err := s.Connections.DecideConnReview(ctx, org, review, c.user, approve, comment)
	switch {
	case errors.Is(err, connect.ErrCommandInvalid):
		return connect.ConnReview{}, decideBad, nil
	case errors.Is(err, connect.ErrNotReviewer):
		return connect.ConnReview{}, decideForbidden, nil
	case errors.Is(err, connect.ErrReviewDecided):
		return connect.ConnReview{}, decideConflict, nil
	case errors.Is(err, connect.ErrNotFound):
		return connect.ConnReview{}, decideNotFound, nil
	case err != nil:
		return connect.ConnReview{}, 0, err
	}
	out.MayDecide = false
	return out, decided, nil
}

const connReviewDecided = "This connection was already decided, or its time ran out."

// ApproveConnectionReview implements POST /orgs/{orgId}/connection-reviews/{reviewId}/approve.
func (s *Server) ApproveConnectionReview(ctx context.Context, req apigen.ApproveConnectionReviewRequestObject) (apigen.ApproveConnectionReviewResponseObject, error) {
	comment := ""
	if req.Body != nil {
		comment = deref(req.Body.Comment)
	}
	r, outcome, err := s.decideConnReview(ctx, req.OrgId, req.ReviewId, true, comment)
	if err != nil {
		return nil, err
	}
	switch outcome {
	case decideBad:
		return apigen.ApproveConnectionReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A comment holds at most 1,000 characters.")}, nil
	case decideForbidden:
		return apigen.ApproveConnectionReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case decideNotFound:
		return apigen.ApproveConnectionReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case decideConflict:
		return apigen.ApproveConnectionReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", connReviewDecided)}, nil
	}
	return apigen.ApproveConnectionReview200JSONResponse(toAPIConnectionReview(r)), nil
}

// DenyConnectionReview implements POST /orgs/{orgId}/connection-reviews/{reviewId}/deny.
func (s *Server) DenyConnectionReview(ctx context.Context, req apigen.DenyConnectionReviewRequestObject) (apigen.DenyConnectionReviewResponseObject, error) {
	r, outcome, err := s.decideConnReview(ctx, req.OrgId, req.ReviewId, false, deref(req.Body.Comment))
	if err != nil {
		return nil, err
	}
	switch outcome {
	case decideBad:
		return apigen.DenyConnectionReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Refusing a connection needs a comment of at most 1,000 characters.")}, nil
	case decideForbidden:
		return apigen.DenyConnectionReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case decideNotFound:
		return apigen.DenyConnectionReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case decideConflict:
		return apigen.DenyConnectionReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", connReviewDecided)}, nil
	}
	return apigen.DenyConnectionReview200JSONResponse(toAPIConnectionReview(r)), nil
}
