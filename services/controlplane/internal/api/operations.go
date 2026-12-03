// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"net/url"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Operations & HA's operations (ADR-0080), forwarded like the other
// modules' with the caller in the system organization: the installation is
// what the module watches. Starting a drill and taking a diagnostics
// bundle need the module entitled now; reading and ending a drill stay
// open after expiry.

var (
	operationsReaders  = []authz.Permission{authz.InstallOperationsRead, authz.InstallOperationsManage}
	operationsManagers = []authz.Permission{authz.InstallOperationsManage}
	// diagnosticsOK: a download is refused when its audit event is.
	diagnosticsOK = []int{http.StatusOK, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
)

// operations is a call to Operations & HA at /orgs/{system}/operations/path.
func operations(method, path string) moduleCall {
	return moduleCall{org: store.SystemOrgID, module: modules.OperationsHA, method: method,
		path: "/orgs/" + store.SystemOrgID.String() + "/operations" + path, query: url.Values{}}
}

// GetOperationsOverview implements GET /system/operations/overview.
func (s *Server) GetOperationsOverview(ctx context.Context, _ apigen.GetOperationsOverviewRequestObject) (apigen.GetOperationsOverviewResponseObject, error) {
	call := operations(http.MethodGet, "/overview")
	call.need, call.ok = operationsReaders, readOK
	return s.forward(ctx, call)
}

// ListOperationsIncidents implements GET /system/operations/incidents.
func (s *Server) ListOperationsIncidents(ctx context.Context, req apigen.ListOperationsIncidentsRequestObject) (apigen.ListOperationsIncidentsResponseObject, error) {
	call := operations(http.MethodGet, "/incidents")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.Status != nil {
		call.query.Set("status", string(*req.Params.Status))
	}
	if req.Params.Kind != nil {
		call.query.Set("kind", string(*req.Params.Kind))
	}
	call.need, call.ok = operationsReaders, readOK
	return s.forward(ctx, call)
}

// ListOperationsDrills implements GET /system/operations/drills.
func (s *Server) ListOperationsDrills(ctx context.Context, req apigen.ListOperationsDrillsRequestObject) (apigen.ListOperationsDrillsResponseObject, error) {
	call := operations(http.MethodGet, "/drills")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), operationsReaders, readOK
	return s.forward(ctx, call)
}

// StartOperationsDrill implements POST /system/operations/drills.
func (s *Server) StartOperationsDrill(ctx context.Context, req apigen.StartOperationsDrillRequestObject) (apigen.StartOperationsDrillResponseObject, error) {
	call := operations(http.MethodPost, "/drills")
	call.body, call.write, call.need, call.ok = req.Body, true, operationsManagers, createOK
	return s.forward(ctx, call)
}

// GetOperationsDrill implements GET /system/operations/drills/{drillId}.
func (s *Server) GetOperationsDrill(ctx context.Context, req apigen.GetOperationsDrillRequestObject) (apigen.GetOperationsDrillResponseObject, error) {
	call := operations(http.MethodGet, "/drills/"+req.DrillId.String())
	call.need, call.ok = operationsReaders, readOK
	return s.forward(ctx, call)
}

// EndOperationsDrill implements POST /system/operations/drills/{drillId}/end:
// open after the license's expiry.
func (s *Server) EndOperationsDrill(ctx context.Context, req apigen.EndOperationsDrillRequestObject) (apigen.EndOperationsDrillResponseObject, error) {
	call := operations(http.MethodPost, "/drills/"+req.DrillId.String()+"/end")
	call.body, call.need, call.ok = req.Body, operationsManagers, changeOK
	return s.forward(ctx, call)
}

// GetOperationsDiagnostics implements GET /system/operations/diagnostics:
// a download, with the digest of what is sent.
func (s *Server) GetOperationsDiagnostics(ctx context.Context, _ apigen.GetOperationsDiagnosticsRequestObject) (apigen.GetOperationsDiagnosticsResponseObject, error) {
	call := operations(http.MethodGet, "/diagnostics")
	call.write, call.need, call.ok = true, operationsManagers, diagnosticsOK
	m, err := s.forward(ctx, call)
	if err != nil {
		return nil, err
	}
	return diagnosticsContent{m}, nil
}

type diagnosticsContent struct{ moduleAnswer }

func (d diagnosticsContent) VisitGetOperationsDiagnosticsResponse(w http.ResponseWriter) error {
	return d.attachment(w, "bastionos-diagnostics.json")
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitGetOperationsOverviewResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListOperationsIncidentsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListOperationsDrillsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitStartOperationsDrillResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetOperationsDrillResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitEndOperationsDrillResponse(w http.ResponseWriter) error {
	return m.write(w)
}
