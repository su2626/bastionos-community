// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// Compliance Center's operations (premium ADR-0005, ADR-0079), forwarded
// like the other modules'. Launching a campaign, deciding, making a pack
// and setting its schedule need the module entitled now; reading, ending a
// campaign early (which revokes nothing once the license has ended) and
// stopping the schedule stay open after expiry. A campaign's reviewers are
// named per campaign, so its reading, its items and the decisions are
// open to any member: the module answers only its reviewers and readers.

// compliance is a call to Compliance Center in org; {org} in path is
// replaced.
func compliance(org uuid.UUID, method, path string) moduleCall {
	return moduleCall{org: org, module: modules.ComplianceCenter, method: method,
		path: "/orgs/" + org.String() + path[len("/orgs/{org}"):], query: url.Values{}}
}

var (
	complianceReaders  = []authz.Permission{authz.ComplianceRead, authz.ComplianceManage}
	complianceManagers = []authz.Permission{authz.ComplianceManage}
	// startOK: the work starts and is followed in its status.
	startOK = []int{http.StatusAccepted, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
	// contentOK: a download is refused when its audit event is.
	contentOK = []int{http.StatusOK, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
)

func campaignPath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/recertification-campaigns/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// ListRecertificationCampaigns implements GET /orgs/{orgId}/recertification-campaigns.
func (s *Server) ListRecertificationCampaigns(ctx context.Context, req apigen.ListRecertificationCampaignsRequestObject) (apigen.ListRecertificationCampaignsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/recertification-campaigns")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.Status != nil {
		call.query.Set("status", string(*req.Params.Status))
	}
	call.need, call.ok = complianceReaders, readOK
	return s.forward(ctx, call)
}

// CreateRecertificationCampaign implements POST /orgs/{orgId}/recertification-campaigns.
func (s *Server) CreateRecertificationCampaign(ctx context.Context, req apigen.CreateRecertificationCampaignRequestObject) (apigen.CreateRecertificationCampaignResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, "/orgs/{org}/recertification-campaigns")
	call.body, call.write, call.need, call.ok = req.Body, true, complianceManagers, startOK
	return s.forward(ctx, call)
}

// GetRecertificationCampaign implements GET .../recertification-campaigns/{campaignId}:
// a reader or one of its reviewers, which the module checks.
func (s *Server) GetRecertificationCampaign(ctx context.Context, req apigen.GetRecertificationCampaignRequestObject) (apigen.GetRecertificationCampaignResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, campaignPath(req.CampaignId, ""))
	call.ok = readOK
	return s.forward(ctx, call)
}

// CloseRecertificationCampaign implements POST .../recertification-campaigns/{campaignId}/close.
func (s *Server) CloseRecertificationCampaign(ctx context.Context, req apigen.CloseRecertificationCampaignRequestObject) (apigen.CloseRecertificationCampaignResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, campaignPath(req.CampaignId, "close"))
	call.need, call.ok = complianceManagers, changeOK
	return s.forward(ctx, call)
}

// ListRecertificationItems implements GET /orgs/{orgId}/recertification-items:
// a reader, or a reviewer of the campaign, who never sees their own.
func (s *Server) ListRecertificationItems(ctx context.Context, req apigen.ListRecertificationItemsRequestObject) (apigen.ListRecertificationItemsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/recertification-items")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	call.query.Set("campaign_id", req.Params.CampaignId.String())
	if req.Params.Decision != nil {
		call.query.Set("decision", string(*req.Params.Decision))
	}
	if req.Params.Kind != nil {
		call.query.Set("kind", string(*req.Params.Kind))
	}
	if req.Params.Q != nil {
		call.query.Set("q", *req.Params.Q)
	}
	call.ok = readOK
	return s.forward(ctx, call)
}

// DecideRecertificationItems implements POST /orgs/{orgId}/recertification-items/decide:
// a reviewer of the campaign, which the module checks.
func (s *Server) DecideRecertificationItems(ctx context.Context, req apigen.DecideRecertificationItemsRequestObject) (apigen.DecideRecertificationItemsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, "/orgs/{org}/recertification-items/decide")
	call.body, call.write, call.ok = req.Body, true, changeOK
	return s.forward(ctx, call)
}

// ListRecertificationReviews implements GET /orgs/{orgId}/recertification-reviews:
// any member, for the campaigns they review.
func (s *Server) ListRecertificationReviews(ctx context.Context, req apigen.ListRecertificationReviewsRequestObject) (apigen.ListRecertificationReviewsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/recertification-reviews")
	call.ok = readOK
	return s.forward(ctx, call)
}

// ListEvidencePacks implements GET /orgs/{orgId}/evidence-packs.
func (s *Server) ListEvidencePacks(ctx context.Context, req apigen.ListEvidencePacksRequestObject) (apigen.ListEvidencePacksResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/evidence-packs")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), complianceReaders, readOK
	return s.forward(ctx, call)
}

// CreateEvidencePack implements POST /orgs/{orgId}/evidence-packs.
func (s *Server) CreateEvidencePack(ctx context.Context, req apigen.CreateEvidencePackRequestObject) (apigen.CreateEvidencePackResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, "/orgs/{org}/evidence-packs")
	call.write, call.need, call.ok = true, complianceManagers, startOK
	return s.forward(ctx, call)
}

// GetEvidencePack implements GET /orgs/{orgId}/evidence-packs/{packId}.
func (s *Server) GetEvidencePack(ctx context.Context, req apigen.GetEvidencePackRequestObject) (apigen.GetEvidencePackResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/evidence-packs/"+req.PackId.String())
	call.need, call.ok = complianceReaders, readOK
	return s.forward(ctx, call)
}

// GetEvidencePackContent implements GET .../evidence-packs/{packId}/content:
// the exact bytes, as an attachment, with the digest of what is sent.
func (s *Server) GetEvidencePackContent(ctx context.Context, req apigen.GetEvidencePackContentRequestObject) (apigen.GetEvidencePackContentResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/evidence-packs/"+req.PackId.String()+"/content")
	call.need, call.ok = complianceReaders, contentOK
	m, err := s.forward(ctx, call)
	if err != nil {
		return nil, err
	}
	return packContent{moduleAnswer: m, id: req.PackId}, nil
}

// GetEvidenceSchedule implements GET /orgs/{orgId}/evidence-schedule.
func (s *Server) GetEvidenceSchedule(ctx context.Context, req apigen.GetEvidenceScheduleRequestObject) (apigen.GetEvidenceScheduleResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/evidence-schedule")
	call.need, call.ok = complianceReaders, readOK
	return s.forward(ctx, call)
}

// SetEvidenceSchedule implements PUT /orgs/{orgId}/evidence-schedule.
func (s *Server) SetEvidenceSchedule(ctx context.Context, req apigen.SetEvidenceScheduleRequestObject) (apigen.SetEvidenceScheduleResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPut, "/orgs/{org}/evidence-schedule")
	call.body, call.write, call.need, call.ok = req.Body, true, complianceManagers, changeOK
	return s.forward(ctx, call)
}

// DeleteEvidenceSchedule implements DELETE /orgs/{orgId}/evidence-schedule:
// open after the license's expiry.
func (s *Server) DeleteEvidenceSchedule(ctx context.Context, req apigen.DeleteEvidenceScheduleRequestObject) (apigen.DeleteEvidenceScheduleResponseObject, error) {
	call := compliance(req.OrgId, http.MethodDelete, "/orgs/{org}/evidence-schedule")
	call.need, call.ok = complianceManagers, deleteOK
	return s.forward(ctx, call)
}

// packContent writes a pack as a download, with the SHA-256 of the bytes
// sent: the auditor compares it with the digest the audit chain records.
type packContent struct {
	moduleAnswer
	id uuid.UUID
}

func (p packContent) VisitGetEvidencePackContentResponse(w http.ResponseWriter) error {
	return p.attachment(w, "evidence-pack-"+p.id.String()+".json")
}

// attachment writes a 200 answer as a JSON download named filename, with
// the SHA-256 of the bytes sent; any other answer as it is.
func (m moduleAnswer) attachment(w http.ResponseWriter, filename string) error {
	if m.status != http.StatusOK {
		return m.write(w)
	}
	sum := sha256.Sum256(m.body)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(m.body)))
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(sum[:]))
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(m.body)
	return err
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitListRecertificationCampaignsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateRecertificationCampaignResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetRecertificationCampaignResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCloseRecertificationCampaignResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListRecertificationItemsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDecideRecertificationItemsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListRecertificationReviewsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListEvidencePacksResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitCreateEvidencePackResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetEvidencePackResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitGetEvidenceScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitSetEvidenceScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteEvidenceScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
