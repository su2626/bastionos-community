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

// Secrets Autopilot's operations (ADR-0077), forwarded like Access
// Workflow's. Saving or running a schedule needs the module entitled
// now; reading and deleting stay open after expiry.

// sa is a call to Secrets Autopilot in org; {org} in path is replaced.
func sa(org uuid.UUID, method, path string) moduleCall {
	return moduleCall{org: org, module: modules.SecretsAutopilot, method: method,
		path: "/orgs/" + org.String() + path[len("/orgs/{org}"):], query: url.Values{}}
}

var (
	scheduleReaders = []authz.Permission{authz.AccountsRead, authz.SecretsWrite}
	scheduleWriters = []authz.Permission{authz.SecretsWrite}
)

func schedulePath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/rotation-schedules/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// ListRotationSchedules implements GET /orgs/{orgId}/rotation-schedules.
func (s *Server) ListRotationSchedules(ctx context.Context, req apigen.ListRotationSchedulesRequestObject) (apigen.ListRotationSchedulesResponseObject, error) {
	call := sa(req.OrgId, http.MethodGet, "/orgs/{org}/rotation-schedules")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), scheduleReaders, readOK
	return s.forward(ctx, call)
}

// CreateRotationSchedule implements POST /orgs/{orgId}/rotation-schedules.
func (s *Server) CreateRotationSchedule(ctx context.Context, req apigen.CreateRotationScheduleRequestObject) (apigen.CreateRotationScheduleResponseObject, error) {
	call := sa(req.OrgId, http.MethodPost, "/orgs/{org}/rotation-schedules")
	call.body, call.write, call.need, call.ok = req.Body, true, scheduleWriters, createOK
	return s.forward(ctx, call)
}

// GetRotationSchedule implements GET /orgs/{orgId}/rotation-schedules/{scheduleId}.
func (s *Server) GetRotationSchedule(ctx context.Context, req apigen.GetRotationScheduleRequestObject) (apigen.GetRotationScheduleResponseObject, error) {
	call := sa(req.OrgId, http.MethodGet, schedulePath(req.ScheduleId, ""))
	call.need, call.ok = scheduleReaders, readOK
	return s.forward(ctx, call)
}

// ReplaceRotationSchedule implements PUT /orgs/{orgId}/rotation-schedules/{scheduleId}.
func (s *Server) ReplaceRotationSchedule(ctx context.Context, req apigen.ReplaceRotationScheduleRequestObject) (apigen.ReplaceRotationScheduleResponseObject, error) {
	call := sa(req.OrgId, http.MethodPut, schedulePath(req.ScheduleId, ""))
	call.body, call.write, call.need, call.ok = req.Body, true, scheduleWriters, changeOK
	return s.forward(ctx, call)
}

// DeleteRotationSchedule implements DELETE /orgs/{orgId}/rotation-schedules/{scheduleId}:
// open after the license's expiry.
func (s *Server) DeleteRotationSchedule(ctx context.Context, req apigen.DeleteRotationScheduleRequestObject) (apigen.DeleteRotationScheduleResponseObject, error) {
	call := sa(req.OrgId, http.MethodDelete, schedulePath(req.ScheduleId, ""))
	call.need, call.ok = scheduleWriters, deleteOK
	return s.forward(ctx, call)
}

// RunRotationSchedule implements POST .../rotation-schedules/{scheduleId}/run.
func (s *Server) RunRotationSchedule(ctx context.Context, req apigen.RunRotationScheduleRequestObject) (apigen.RunRotationScheduleResponseObject, error) {
	call := sa(req.OrgId, http.MethodPost, schedulePath(req.ScheduleId, "run"))
	call.write, call.need, call.ok = true, scheduleWriters, changeOK
	return s.forward(ctx, call)
}

// ListRotationScheduleAccounts implements GET .../rotation-schedules/{scheduleId}/accounts.
func (s *Server) ListRotationScheduleAccounts(ctx context.Context, req apigen.ListRotationScheduleAccountsRequestObject) (apigen.ListRotationScheduleAccountsResponseObject, error) {
	call := sa(req.OrgId, http.MethodGet, schedulePath(req.ScheduleId, "accounts"))
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), scheduleReaders, readOK
	return s.forward(ctx, call)
}

// ListRotationRuns implements GET /orgs/{orgId}/rotation-runs.
func (s *Server) ListRotationRuns(ctx context.Context, req apigen.ListRotationRunsRequestObject) (apigen.ListRotationRunsResponseObject, error) {
	call := sa(req.OrgId, http.MethodGet, "/orgs/{org}/rotation-runs")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.ScheduleId != nil {
		call.query.Set("schedule_id", req.Params.ScheduleId.String())
	}
	if req.Params.AccountId != nil {
		call.query.Set("account_id", req.Params.AccountId.String())
	}
	if req.Params.Status != nil {
		call.query.Set("status", string(*req.Params.Status))
	}
	call.need, call.ok = scheduleReaders, readOK
	return s.forward(ctx, call)
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitListRotationSchedulesResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateRotationScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetRotationScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitReplaceRotationScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteRotationScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitRunRotationScheduleResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListRotationScheduleAccountsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListRotationRunsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
