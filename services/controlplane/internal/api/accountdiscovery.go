// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// Account discovery of Infrastructure Discovery (ADR-0140), forwarded like
// its sources: reading needs accounts:read, the rest accounts:write, the
// permission a scan needs. Deleting a job stays open after expiry.

var (
	accountDiscoveryReaders = []authz.Permission{authz.AccountsRead, authz.AccountsWrite}
	accountDiscoveryWriters = []authz.Permission{authz.AccountsWrite}
)

func accountJobPath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/account-discovery-jobs/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// ListAccountDiscoveryJobs implements GET /orgs/{orgId}/account-discovery-jobs.
func (s *Server) ListAccountDiscoveryJobs(ctx context.Context, req apigen.ListAccountDiscoveryJobsRequestObject) (apigen.ListAccountDiscoveryJobsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/account-discovery-jobs")
	call.need, call.ok = accountDiscoveryReaders, readOK
	return s.forward(ctx, call)
}

// CreateAccountDiscoveryJob implements POST /orgs/{orgId}/account-discovery-jobs.
func (s *Server) CreateAccountDiscoveryJob(ctx context.Context, req apigen.CreateAccountDiscoveryJobRequestObject) (apigen.CreateAccountDiscoveryJobResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, "/orgs/{org}/account-discovery-jobs")
	call.body, call.write, call.need, call.ok = req.Body, true, accountDiscoveryWriters, createOK
	return s.forward(ctx, call)
}

// GetAccountDiscoveryJob implements GET /orgs/{orgId}/account-discovery-jobs/{jobId}.
func (s *Server) GetAccountDiscoveryJob(ctx context.Context, req apigen.GetAccountDiscoveryJobRequestObject) (apigen.GetAccountDiscoveryJobResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, accountJobPath(req.JobId, ""))
	call.need, call.ok = accountDiscoveryReaders, readOK
	return s.forward(ctx, call)
}

// ReplaceAccountDiscoveryJob implements PUT /orgs/{orgId}/account-discovery-jobs/{jobId}.
func (s *Server) ReplaceAccountDiscoveryJob(ctx context.Context, req apigen.ReplaceAccountDiscoveryJobRequestObject) (apigen.ReplaceAccountDiscoveryJobResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPut, accountJobPath(req.JobId, ""))
	call.body, call.write, call.need, call.ok = req.Body, true, accountDiscoveryWriters, changeOK
	return s.forward(ctx, call)
}

// DeleteAccountDiscoveryJob implements DELETE /orgs/{orgId}/account-discovery-jobs/{jobId}.
func (s *Server) DeleteAccountDiscoveryJob(ctx context.Context, req apigen.DeleteAccountDiscoveryJobRequestObject) (apigen.DeleteAccountDiscoveryJobResponseObject, error) {
	call := discovery(req.OrgId, http.MethodDelete, accountJobPath(req.JobId, ""))
	call.need, call.ok = accountDiscoveryWriters, deleteOK
	return s.forward(ctx, call)
}

// RunAccountDiscoveryJob implements POST .../account-discovery-jobs/{jobId}/run.
func (s *Server) RunAccountDiscoveryJob(ctx context.Context, req apigen.RunAccountDiscoveryJobRequestObject) (apigen.RunAccountDiscoveryJobResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, accountJobPath(req.JobId, "run"))
	call.write, call.need, call.ok = true, accountDiscoveryWriters, syncOK
	return s.forward(ctx, call)
}

// ListAccountDiscoveryRuns implements GET /orgs/{orgId}/account-discovery-runs.
func (s *Server) ListAccountDiscoveryRuns(ctx context.Context, req apigen.ListAccountDiscoveryRunsRequestObject) (apigen.ListAccountDiscoveryRunsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/account-discovery-runs")
	call.query = pageQuery(req.Params.Limit, nil)
	if req.Params.JobId != nil {
		call.query.Set("job_id", req.Params.JobId.String())
	}
	call.need, call.ok = accountDiscoveryReaders, readOK
	return s.forward(ctx, call)
}

// ListAccountDiscoveryHosts implements GET /orgs/{orgId}/account-discovery-hosts.
func (s *Server) ListAccountDiscoveryHosts(ctx context.Context, req apigen.ListAccountDiscoveryHostsRequestObject) (apigen.ListAccountDiscoveryHostsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/account-discovery-hosts")
	call.query = pageQuery(req.Params.Limit, nil)
	call.need, call.ok = accountDiscoveryReaders, readOK
	return s.forward(ctx, call)
}

// ListDiscoveredAccounts implements GET /orgs/{orgId}/discovered-accounts.
func (s *Server) ListDiscoveredAccounts(ctx context.Context, req apigen.ListDiscoveredAccountsRequestObject) (apigen.ListDiscoveredAccountsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/discovered-accounts")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.AssetId != nil {
		call.query.Set("asset_id", req.Params.AssetId.String())
	}
	if req.Params.State != nil {
		call.query.Set("state", string(*req.Params.State))
	}
	if req.Params.Privileged != nil {
		call.query.Set("privileged", strconv.FormatBool(*req.Params.Privileged))
	}
	if req.Params.Q != nil {
		call.query.Set("q", *req.Params.Q)
	}
	call.need, call.ok = accountDiscoveryReaders, readOK
	return s.forward(ctx, call)
}

// IgnoreDiscoveredAccounts implements POST /orgs/{orgId}/discovered-accounts/ignore.
func (s *Server) IgnoreDiscoveredAccounts(ctx context.Context, req apigen.IgnoreDiscoveredAccountsRequestObject) (apigen.IgnoreDiscoveredAccountsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, "/orgs/{org}/discovered-accounts/ignore")
	call.body, call.write, call.need, call.ok = req.Body, true, accountDiscoveryWriters, readOK
	return s.forward(ctx, call)
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitListAccountDiscoveryJobsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateAccountDiscoveryJobResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetAccountDiscoveryJobResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitReplaceAccountDiscoveryJobResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteAccountDiscoveryJobResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitRunAccountDiscoveryJobResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListAccountDiscoveryRunsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListAccountDiscoveryHostsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListDiscoveredAccountsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitIgnoreDiscoveredAccountsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
