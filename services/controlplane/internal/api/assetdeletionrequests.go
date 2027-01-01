// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Asset deletion requests (ADR-0165): whoever sees an asset asks, somebody
// who holds assets:delete approves, and the approval deletes the asset.

func historyChoice(erase bool) apigen.AssetHistoryChoice {
	if erase {
		return apigen.AssetHistoryChoiceErase
	}
	return apigen.AssetHistoryChoiceKeep
}

// deletionJudge tells what the caller may do of deletion requests. It
// remembers what it looked up, for the length of one request.
type deletionJudge struct {
	s      *Server
	org    uuid.UUID
	c      caller
	alone  *bool
	erases map[uuid.UUID]bool
}

func (s *Server) deletionJudge(org uuid.UUID, c caller) *deletionJudge {
	return &deletionJudge{s: s, org: org, c: c, erases: map[uuid.UUID]bool{}}
}

// approver reports whether the caller holds the right to approve.
func (j *deletionJudge) approver() bool { return j.c.may(authz.AssetsDelete, authz.InstallOrgsWrite) }

// own reports whether the caller may approve their own requests: they hold
// the right, and nobody else does.
func (j *deletionJudge) own(ctx context.Context) (bool, error) {
	if !j.approver() {
		return false, nil
	}
	if j.alone == nil {
		others, err := j.s.Authz.OthersHold(ctx, j.org, j.c.user.ID, authz.AssetsDelete, authz.InstallOrgsWrite)
		if err != nil {
			return false, err
		}
		alone := !others
		j.alone = &alone
	}
	return *j.alone, nil
}

func (j *deletionJudge) mayApprove(ctx context.Context, r inventory.DeletionRequest) (bool, error) {
	if r.Status != inventory.DeletionPending || !j.approver() {
		return false, nil
	}
	if r.RequestedBy != j.c.user.ID {
		return true, nil
	}
	return j.own(ctx)
}

// mayErase reports whether the caller or who asked holds history:erase in
// the organization itself: no installation role stands in for it
// (ADR-0164).
func (j *deletionJudge) mayErase(ctx context.Context, r inventory.DeletionRequest) (bool, error) {
	if j.c.inOrg.Has(authz.HistoryErase) {
		return true, nil
	}
	if may, known := j.erases[r.RequestedBy]; known {
		return may, nil
	}
	u, err := j.s.IAM.GetUser(ctx, r.RequestedBy)
	if err != nil {
		return false, err
	}
	perms, err := j.s.Authz.Permissions(ctx, j.org, u)
	if err != nil {
		return false, err
	}
	j.erases[r.RequestedBy] = perms.Has(authz.HistoryErase)
	return j.erases[r.RequestedBy], nil
}

func (j *deletionJudge) toAPI(ctx context.Context, r inventory.DeletionRequest) (apigen.AssetDeletionRequest, error) {
	out := apigen.AssetDeletionRequest{Id: r.ID, AssetId: r.Asset, AssetName: r.AssetName, RequestedBy: r.RequestedBy, RequestedByUsername: r.Requester,
		Reason: r.Reason, History: historyChoice(r.Erase), Status: apigen.AssetDeletionRequestStatus(r.Status), CreatedAt: r.CreatedAt,
		DecidedAt: r.DecidedAt, DecidedBy: r.DecidedBy, DecidedByUsername: emptyNil(r.Decider), Comment: emptyNil(r.Comment), SelfApproved: r.SelfApproved}
	if r.AssetStatus != "" {
		st := apigen.OrganizationStatus(r.AssetStatus)
		out.AssetStatus = &st
	}
	var err error
	if out.MayDecide, err = j.mayApprove(ctx, r); err != nil {
		return out, err
	}
	if r.Status == inventory.DeletionPending {
		out.MayEraseHistory, err = j.mayErase(ctx, r)
	}
	return out, err
}

func toAPIPendingDeletion(r inventory.DeletionRequest, viewer uuid.UUID) *apigen.PendingAssetDeletion {
	return &apigen.PendingAssetDeletion{Id: r.ID, RequestedByUsername: emptyNil(r.Requester), RequestedAt: r.CreatedAt,
		History: historyChoice(r.Erase), Mine: r.RequestedBy == viewer}
}

// markPendingDeletions tells on each asset whether its deletion is asked
// for.
func (s *Server) markPendingDeletions(ctx context.Context, org, viewer uuid.UUID, assets []apigen.Asset) error {
	ids := make([]uuid.UUID, len(assets))
	for i, a := range assets {
		ids[i] = a.Id
	}
	pending, err := s.Inventory.PendingDeletions(ctx, org, viewer, ids)
	if err != nil {
		return err
	}
	for i := range assets {
		if r, ok := pending[assets[i].Id]; ok {
			assets[i].PendingDeletion = toAPIPendingDeletion(r, viewer)
		}
	}
	return nil
}

// seesAsset reports whether the caller sees an asset: they read the
// inventory, or an access rule lets them open it. A token only has the
// first: what a user may open is not in its scope.
func (s *Server) seesAsset(ctx context.Context, org uuid.UUID, c caller, asset uuid.UUID) (bool, error) {
	if c.may(authz.AssetsRead, authz.InstallOrgsRead) {
		return true, nil
	}
	if _, token := authz.TokenScopeFrom(ctx); token || s.Access == nil {
		return false, nil
	}
	reach, _, err := s.Access.Reach(ctx, org, []uuid.UUID{c.user.ID}, time.Now())
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(reach[c.user.ID], func(a access.ReachAccount) bool { return a.Asset == asset }), nil
}

// RequestAssetDeletion implements POST /orgs/{orgId}/assets/{assetId}/deletion-requests.
func (s *Server) RequestAssetDeletion(ctx context.Context, req apigen.RequestAssetDeletionRequestObject) (apigen.RequestAssetDeletionResponseObject, error) {
	c, visible, _, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.RequestAssetDeletion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if err != nil {
		return nil, err
	}
	if !visible {
		return nf, nil
	}
	if sees, err := s.seesAsset(ctx, req.OrgId, c, req.AssetId); err != nil {
		return nil, err
	} else if !sees {
		return nf, nil
	}
	erase := false
	if h := req.Body.History; h != nil {
		if !h.Valid() {
			return apigen.RequestAssetDeletion400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("history is keep or erase.")}, nil
		}
		erase = *h == apigen.AssetHistoryChoiceErase
	}
	// The right to erase of who asks counts for the approval: a token
	// never brings it (ADR-0164).
	if _, token := authz.TokenScopeFrom(ctx); token && erase {
		return apigen.RequestAssetDeletion403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r, err := s.Inventory.RequestDeletion(ctx, req.OrgId, req.AssetId, c.user.ID, req.Body.Reason, erase)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.RequestAssetDeletion400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A reason of at most 1,000 characters is needed.")}, nil
	case errors.Is(err, inventory.ErrDeletionRequested), errors.Is(err, iam.ErrConflict):
		return apigen.RequestAssetDeletion409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DELETION_ALREADY_REQUESTED",
			"The deletion of this asset is already asked for")}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.deletionJudge(req.OrgId, c).toAPI(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.RequestAssetDeletion201JSONResponse(out), nil
}

// ListAssetDeletionRequests implements GET /orgs/{orgId}/asset-deletion-requests.
func (s *Server) ListAssetDeletionRequests(ctx context.Context, req apigen.ListAssetDeletionRequestsRequestObject) (apigen.ListAssetDeletionRequestsResponseObject, error) {
	c, visible, reads, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAssetDeletionRequests404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	view := apigen.ListAssetDeletionRequestsParamsViewToReview
	if req.Params.View != nil {
		view = *req.Params.View
	}
	f := inventory.DeletionRequestFilter{}
	if req.Params.Status != nil {
		f.Status = string(*req.Params.Status)
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !view.Valid() || !inventory.ValidDeletionStatus(f.Status) || !ok {
		return apigen.ListAssetDeletionRequests400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown view or status, or invalid cursor.")}, nil
	}
	judge := s.deletionJudge(req.OrgId, c)
	out := apigen.AssetDeletionRequestPage{Items: []apigen.AssetDeletionRequest{}}
	noStore := "no-store"
	answer := func() apigen.ListAssetDeletionRequestsResponseObject {
		return apigen.ListAssetDeletionRequests200JSONResponse{Body: out, Headers: apigen.ListAssetDeletionRequests200ResponseHeaders{CacheControl: &noStore}}
	}
	switch view {
	case apigen.ListAssetDeletionRequestsParamsViewMine:
		f.By = c.user.ID
	case apigen.ListAssetDeletionRequestsParamsViewAll:
		if !reads {
			return apigen.ListAssetDeletionRequests403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
		}
	default:
		if !judge.approver() || (f.Status != "" && f.Status != inventory.DeletionPending) {
			return answer(), nil
		}
		f.Status = inventory.DeletionPending
		own, err := judge.own(ctx)
		if err != nil {
			return nil, err
		}
		if !own {
			f.NotBy = c.user.ID
		}
	}
	list, next, err := s.Inventory.DeletionRequests(ctx, req.OrgId, f, p)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		item, err := judge.toAPI(ctx, r)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, item)
	}
	out.NextCursor = emptyNil(next)
	return answer(), nil
}

const (
	requestDecidedTitle = "This deletion request is already decided"
	deletionComment     = "A comment holds at most 1,000 characters; refusing needs one."
)

// ApproveAssetDeletion implements POST /orgs/{orgId}/asset-deletion-requests/{requestId}/approve.
func (s *Server) ApproveAssetDeletion(ctx context.Context, req apigen.ApproveAssetDeletionRequestObject) (apigen.ApproveAssetDeletionResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsDelete, true)
	nf := apigen.ApproveAssetDeletion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	no := apigen.ApproveAssetDeletion403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}
	refuse := func(p apigen.ConflictApplicationProblemPlusJSONResponse) (apigen.ApproveAssetDeletionResponseObject, error) {
		return apigen.ApproveAssetDeletion409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: p}, nil
	}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return no, nil
	}
	r, err := s.Inventory.DeletionRequest(ctx, req.OrgId, req.RequestId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	judge := s.deletionJudge(req.OrgId, c)
	own, err := judge.own(ctx)
	if err != nil {
		return nil, err
	}
	if r.Erase && r.Status == inventory.DeletionPending {
		if may, err := judge.mayErase(ctx, r); err != nil {
			return nil, err
		} else if !may {
			return apigen.ApproveAssetDeletion403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
				newProblem(http.StatusForbidden, "HISTORY_ERASE_REQUIRED", "Erasing the history needs its own right",
					"Neither who asked nor you may erase the history of an asset."))}, nil
		}
	}
	comment := ""
	if req.Body != nil {
		comment = deref(req.Body.Comment)
	}
	r, err = s.Inventory.ApproveDeletion(ctx, s.Vault, req.OrgId, req.RequestId, c.user.ID, comment, own)
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ApproveAssetDeletion400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(deletionComment)}, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrOwnRequest):
		return no, nil
	case errors.Is(err, inventory.ErrRequestDecided):
		return refuse(conflict("REQUEST_DECIDED", requestDecidedTitle))
	case errors.Is(err, inventory.ErrAssetActive):
		return refuse(conflict("ASSET_NOT_DISABLED", "The asset must be disabled first"))
	case errors.Is(err, inventory.ErrOpenSessions):
		return refuse(conflict("ASSET_HAS_OPEN_SESSIONS", "A session to this asset, or through it, is open"))
	case errors.Is(err, inventory.ErrJumpHost):
		return refuse(conflict("ASSET_IS_JUMP_HOST", "A zone goes through this asset; choose another jump host first"))
	case errors.Is(err, inventory.ErrRotationOpen):
		return refuse(rotationInProgress())
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "deleting an asset failed on its secrets", "request", req.RequestId.String(), "error", err)
		return apigen.ApproveAssetDeletion503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	if r.Erase && s.Connections != nil {
		s.Connections.KickErasure()
	}
	s.dropAuthority(ctx, r.Asset)
	out, err := judge.toAPI(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.ApproveAssetDeletion200JSONResponse(out), nil
}

// DenyAssetDeletion implements POST /orgs/{orgId}/asset-deletion-requests/{requestId}/deny.
func (s *Server) DenyAssetDeletion(ctx context.Context, req apigen.DenyAssetDeletionRequestObject) (apigen.DenyAssetDeletionResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsDelete, true)
	nf := apigen.DenyAssetDeletion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	no := apigen.DenyAssetDeletion403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return no, nil
	}
	r, err := s.Inventory.DenyDeletion(ctx, req.OrgId, req.RequestId, c.user.ID, deref(req.Body.Comment))
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.DenyAssetDeletion400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(deletionComment)}, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrOwnRequest):
		return no, nil
	case errors.Is(err, inventory.ErrRequestDecided):
		return apigen.DenyAssetDeletion409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REQUEST_DECIDED", requestDecidedTitle)}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.deletionJudge(req.OrgId, c).toAPI(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.DenyAssetDeletion200JSONResponse(out), nil
}

// CancelAssetDeletion implements POST /orgs/{orgId}/asset-deletion-requests/{requestId}/cancel.
func (s *Server) CancelAssetDeletion(ctx context.Context, req apigen.CancelAssetDeletionRequestObject) (apigen.CancelAssetDeletionResponseObject, error) {
	c, visible, _, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.CancelAssetDeletion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	}
	r, err := s.Inventory.CancelDeletion(ctx, req.OrgId, req.RequestId, c.user.ID)
	switch {
	case errors.Is(err, iam.ErrNotFound), errors.Is(err, inventory.ErrNotOwnRequest):
		return nf, nil
	case errors.Is(err, inventory.ErrRequestDecided):
		return apigen.CancelAssetDeletion409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REQUEST_DECIDED", requestDecidedTitle)}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.deletionJudge(req.OrgId, c).toAPI(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.CancelAssetDeletion200JSONResponse(out), nil
}
