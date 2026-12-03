// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Commands held for a review (ADR-0076). Reviewers are members a policy
// names, so the lists of what to review and of one's own commands need
// no permission; the whole list needs sessions:read, within the
// caller's supervision scope.

func toAPICommandReview(r connect.Review) apigen.CommandReview {
	out := apigen.CommandReview{Id: r.ID, ConnectionId: r.Connection, Channel: r.Channel, Source: apigen.CommandReviewSource(r.Source),
		Command: r.Command, Redacted: r.Redacted, UserId: r.User, Username: r.Username, AssetName: r.AssetName,
		AccountUsername: r.Account, ReviewUsers: r.ReviewUsers, ReviewGroups: r.ReviewGroups,
		Policy: apigen.CommandPolicyRef{Id: r.Policy.ID, Name: r.Policy.Name, Version: r.Policy.Version,
			Action: apigen.CommandPolicyAction(cmdpolicy.ActionReview)},
		Status: apigen.CommandReviewStatus(r.Status), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedAt: r.DecidedAt,
		DecidedBy: r.DecidedBy, Comment: r.Comment, MayDecide: r.MayDecide}
	if r.ReviewUsers == nil {
		out.ReviewUsers = []apigen.UUID{}
	}
	if r.ReviewGroups == nil {
		out.ReviewGroups = []apigen.UUID{}
	}
	if r.DecidedName != "" {
		out.DecidedByUsername = &r.DecidedName
	}
	return out
}

// ListCommandReviews implements GET /orgs/{orgId}/command-reviews.
func (s *Server) ListCommandReviews(ctx context.Context, req apigen.ListCommandReviewsRequestObject) (apigen.ListCommandReviewsResponseObject, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListCommandReviews404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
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
		return apigen.ListCommandReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown view or status.")}, nil
	}
	var within []uuid.UUID
	if view == connect.ViewAll {
		if !allowed {
			return apigen.ListCommandReviews403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
		}
		scope, err := s.oversight(ctx, req.OrgId, c)
		if err != nil {
			return nil, err
		}
		within = scope.Within()
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListCommandReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	reviews, next, err := s.Connections.Reviews(ctx, req.OrgId, c.user.ID, view, status, within, p)
	if err != nil {
		return nil, err
	}
	out := apigen.CommandReviewPage{Items: []apigen.CommandReview{}}
	for _, r := range reviews {
		out.Items = append(out.Items, toAPICommandReview(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	noStore := "no-store"
	return apigen.ListCommandReviews200JSONResponse{Body: out, Headers: apigen.ListCommandReviews200ResponseHeaders{CacheControl: &noStore}}, nil
}

// reviewVisible reports whether the caller may see review r: its user, a
// reviewer it names, or who holds sessions:read over its user.
func (s *Server) reviewVisible(ctx context.Context, org uuid.UUID, c caller, allowed bool, r connect.Review, groups []uuid.UUID) (bool, error) {
	if r.User == c.user.ID || r.Reviewer(c.user.ID, groups) {
		return true, nil
	}
	if !allowed {
		return false, nil
	}
	scope, err := s.oversight(ctx, org, c)
	return err == nil && scope.Covers(r.User), err
}

// GetCommandReview implements GET /orgs/{orgId}/command-reviews/{reviewId}.
func (s *Server) GetCommandReview(ctx context.Context, req apigen.GetCommandReviewRequestObject) (apigen.GetCommandReviewResponseObject, error) {
	nf := apigen.GetCommandReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	}
	r, groups, err := s.Connections.GetReview(ctx, req.OrgId, c.user.ID, req.ReviewId)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	if ok, err := s.reviewVisible(ctx, req.OrgId, c, allowed, r, groups); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	noStore := "no-store"
	return apigen.GetCommandReview200JSONResponse{Body: toAPICommandReview(r), Headers: apigen.GetCommandReview200ResponseHeaders{CacheControl: &noStore}}, nil
}

// decideOutcome is how a decision ended.
type decideOutcome int

const (
	decided decideOutcome = iota
	decideBad
	decideForbidden
	decideNotFound
	decideConflict
)

func (s *Server) decideReview(ctx context.Context, req struct {
	org, review uuid.UUID
	approve     bool
	comment     string
}) (connect.Review, decideOutcome, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, req.org, authz.SessionsRead, false)
	if err != nil {
		return connect.Review{}, 0, err
	}
	if !visible {
		return connect.Review{}, decideNotFound, nil
	}
	if !connect.ValidReviewComment(req.comment) {
		return connect.Review{}, decideBad, nil
	}
	r, groups, err := s.Connections.GetReview(ctx, req.org, c.user.ID, req.review)
	if errors.Is(err, connect.ErrNotFound) {
		return connect.Review{}, decideNotFound, nil
	} else if err != nil {
		return connect.Review{}, 0, err
	}
	if ok, err := s.reviewVisible(ctx, req.org, c, allowed, r, groups); err != nil {
		return connect.Review{}, 0, err
	} else if !ok {
		return connect.Review{}, decideNotFound, nil
	}
	out, err := s.Connections.DecideReview(ctx, req.org, req.review, c.user, req.approve, req.comment)
	switch {
	case errors.Is(err, connect.ErrCommandInvalid):
		return connect.Review{}, decideBad, nil
	case errors.Is(err, connect.ErrNotReviewer):
		return connect.Review{}, decideForbidden, nil
	case errors.Is(err, connect.ErrReviewDecided):
		return connect.Review{}, decideConflict, nil
	case errors.Is(err, connect.ErrNotFound):
		return connect.Review{}, decideNotFound, nil
	case err != nil:
		return connect.Review{}, 0, err
	}
	out.MayDecide = false
	return out, decided, nil
}

const reviewDecided = "This command was already decided, or its time ran out."

// ApproveCommandReview implements POST /orgs/{orgId}/command-reviews/{reviewId}/approve.
func (s *Server) ApproveCommandReview(ctx context.Context, req apigen.ApproveCommandReviewRequestObject) (apigen.ApproveCommandReviewResponseObject, error) {
	comment := ""
	if req.Body != nil {
		comment = deref(req.Body.Comment)
	}
	r, outcome, err := s.decideReview(ctx, struct {
		org, review uuid.UUID
		approve     bool
		comment     string
	}{req.OrgId, req.ReviewId, true, comment})
	if err != nil {
		return nil, err
	}
	switch outcome {
	case decideBad:
		return apigen.ApproveCommandReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A comment holds at most 1,000 characters.")}, nil
	case decideForbidden:
		return apigen.ApproveCommandReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case decideNotFound:
		return apigen.ApproveCommandReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case decideConflict:
		return apigen.ApproveCommandReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", reviewDecided)}, nil
	}
	return apigen.ApproveCommandReview200JSONResponse(toAPICommandReview(r)), nil
}

// DenyCommandReview implements POST /orgs/{orgId}/command-reviews/{reviewId}/deny.
func (s *Server) DenyCommandReview(ctx context.Context, req apigen.DenyCommandReviewRequestObject) (apigen.DenyCommandReviewResponseObject, error) {
	r, outcome, err := s.decideReview(ctx, struct {
		org, review uuid.UUID
		approve     bool
		comment     string
	}{req.OrgId, req.ReviewId, false, deref(req.Body.Comment)})
	if err != nil {
		return nil, err
	}
	switch outcome {
	case decideBad:
		return apigen.DenyCommandReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Denying a command needs a comment of at most 1,000 characters.")}, nil
	case decideForbidden:
		return apigen.DenyCommandReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case decideNotFound:
		return apigen.DenyCommandReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case decideConflict:
		return apigen.DenyCommandReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", reviewDecided)}, nil
	}
	return apigen.DenyCommandReview200JSONResponse(toAPICommandReview(r)), nil
}
