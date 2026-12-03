// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"net/url"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// Security Intelligence's operations (premium ADR-0008, ADR-0087),
// forwarded like the other modules'. Nothing here needs the module
// entitled now: after the license, findings stay readable and can still be
// acknowledged or resolved; the module reads nothing more.

var (
	securityReaders  = []authz.Permission{authz.SecurityRead, authz.SecurityManage}
	securityManagers = []authz.Permission{authz.SecurityManage}
)

// security is a call to Security Intelligence at /orgs/{org}/security/path.
func security(org uuid.UUID, method, path string) moduleCall {
	return moduleCall{org: org, module: modules.SecurityIntelligence, method: method,
		path: "/orgs/" + org.String() + "/security" + path, query: url.Values{}}
}

// GetSecuritySummary implements GET /orgs/{orgId}/security/summary.
func (s *Server) GetSecuritySummary(ctx context.Context, req apigen.GetSecuritySummaryRequestObject) (apigen.GetSecuritySummaryResponseObject, error) {
	call := security(req.OrgId, http.MethodGet, "/summary")
	call.need, call.ok = securityReaders, readOK
	return s.forward(ctx, call)
}

// ListSecurityFindings implements GET /orgs/{orgId}/security/findings.
func (s *Server) ListSecurityFindings(ctx context.Context, req apigen.ListSecurityFindingsRequestObject) (apigen.ListSecurityFindingsResponseObject, error) {
	call := security(req.OrgId, http.MethodGet, "/findings")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.Status != nil {
		call.query.Set("status", string(*req.Params.Status))
	}
	if req.Params.Severity != nil {
		call.query.Set("severity", string(*req.Params.Severity))
	}
	if req.Params.Rule != nil {
		call.query.Set("rule", string(*req.Params.Rule))
	}
	call.need, call.ok = securityReaders, readOK
	return s.forward(ctx, call)
}

// GetSecurityFinding implements GET /orgs/{orgId}/security/findings/{findingId}.
func (s *Server) GetSecurityFinding(ctx context.Context, req apigen.GetSecurityFindingRequestObject) (apigen.GetSecurityFindingResponseObject, error) {
	call := security(req.OrgId, http.MethodGet, "/findings/"+req.FindingId.String())
	call.need, call.ok = securityReaders, readOK
	return s.forward(ctx, call)
}

// SetSecurityFindingStatus implements POST .../security/findings/{findingId}/status.
func (s *Server) SetSecurityFindingStatus(ctx context.Context, req apigen.SetSecurityFindingStatusRequestObject) (apigen.SetSecurityFindingStatusResponseObject, error) {
	call := security(req.OrgId, http.MethodPost, "/findings/"+req.FindingId.String()+"/status")
	call.body, call.need, call.ok = req.Body, securityManagers, changeOK
	return s.forward(ctx, call)
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitGetSecuritySummaryResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitListSecurityFindingsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetSecurityFindingResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitSetSecurityFindingStatusResponse(w http.ResponseWriter) error {
	return m.write(w)
}
