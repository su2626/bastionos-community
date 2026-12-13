// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
)

// Compliance Center's monthly reports (ADR-0124), forwarded like its
// packs: making one and changing the settings need the module entitled
// now; reading, downloading and removing the settings stay open after
// expiry.

func reportPath(id uuid.UUID, tail string) string {
	return "/orgs/{org}/compliance-reports/" + id.String() + tail
}

// ListComplianceReports implements GET /orgs/{orgId}/compliance-reports.
func (s *Server) ListComplianceReports(ctx context.Context, req apigen.ListComplianceReportsRequestObject) (apigen.ListComplianceReportsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/compliance-reports")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), complianceReaders, readOK
	return s.forward(ctx, call)
}

// CreateComplianceReport implements POST /orgs/{orgId}/compliance-reports.
func (s *Server) CreateComplianceReport(ctx context.Context, req apigen.CreateComplianceReportRequestObject) (apigen.CreateComplianceReportResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, "/orgs/{org}/compliance-reports")
	call.write, call.need, call.ok = true, complianceManagers, startOK
	if req.Body != nil {
		call.body = req.Body
	}
	return s.forward(ctx, call)
}

// GetComplianceReport implements GET /orgs/{orgId}/compliance-reports/{reportId}.
func (s *Server) GetComplianceReport(ctx context.Context, req apigen.GetComplianceReportRequestObject) (apigen.GetComplianceReportResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, reportPath(req.ReportId, ""))
	call.need, call.ok = complianceReaders, readOK
	return s.forward(ctx, call)
}

// GetComplianceReportContent implements GET .../compliance-reports/{reportId}/content:
// the PDF, as an attachment, with the digest of what is sent.
func (s *Server) GetComplianceReportContent(ctx context.Context, req apigen.GetComplianceReportContentRequestObject) (apigen.GetComplianceReportContentResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, reportPath(req.ReportId, "/content"))
	call.need, call.ok, call.accept = complianceReaders, contentOK, "application/pdf"
	m, err := s.forward(ctx, call)
	if err != nil {
		return nil, err
	}
	return reportContent{moduleAnswer: m, id: req.ReportId}, nil
}

// GetComplianceReportSettings implements GET /orgs/{orgId}/compliance-report-settings.
func (s *Server) GetComplianceReportSettings(ctx context.Context, req apigen.GetComplianceReportSettingsRequestObject) (apigen.GetComplianceReportSettingsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/compliance-report-settings")
	call.need, call.ok = complianceReaders, readOK
	return s.forward(ctx, call)
}

// SetComplianceReportSettings implements PUT /orgs/{orgId}/compliance-report-settings.
func (s *Server) SetComplianceReportSettings(ctx context.Context, req apigen.SetComplianceReportSettingsRequestObject) (apigen.SetComplianceReportSettingsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPut, "/orgs/{org}/compliance-report-settings")
	call.body, call.write, call.need, call.ok = req.Body, true, complianceManagers, changeOK
	return s.forward(ctx, call)
}

// DeleteComplianceReportSettings implements DELETE /orgs/{orgId}/compliance-report-settings:
// open after the license's expiry.
func (s *Server) DeleteComplianceReportSettings(ctx context.Context, req apigen.DeleteComplianceReportSettingsRequestObject) (apigen.DeleteComplianceReportSettingsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodDelete, "/orgs/{org}/compliance-report-settings")
	call.need, call.ok = complianceManagers, deleteOK
	return s.forward(ctx, call)
}

// reportContent writes a report as a PDF download, with the SHA-256 of
// the bytes sent.
type reportContent struct {
	moduleAnswer
	id uuid.UUID
}

func (p reportContent) VisitGetComplianceReportContentResponse(w http.ResponseWriter) error {
	if p.status != http.StatusOK {
		return p.write(w)
	}
	sum := sha256.Sum256(p.body)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="compliance-report-`+p.id.String()+`.pdf"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(p.body)))
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(sum[:]))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(p.body)
	return err
}

func (m moduleAnswer) VisitListComplianceReportsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateComplianceReportResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetComplianceReportResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetComplianceReportSettingsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitSetComplianceReportSettingsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteComplianceReportSettingsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
