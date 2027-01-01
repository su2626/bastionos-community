// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// Premium modules (ADR-0075). The console's module operations are core
// operations: validated, authenticated and frozen here, then forwarded to
// the module over mTLS with the caller in headers. The license is checked
// here: operations that change something need the module entitled now;
// reading, cancelling and revoking stay open after expiry, so that an
// expired license never keeps access open.

// ModuleForwarder reaches the premium modules (package modules).
type ModuleForwarder interface {
	Configured(id string) bool
	Do(ctx context.Context, id, method, path string, query url.Values, c modules.Caller, body any) (modules.Response, error)
	DoAs(ctx context.Context, id, method, path string, query url.Values, c modules.Caller, body any, accept string) (modules.Response, error)
	Stream(ctx context.Context, id, path string, c modules.Caller, accept string) (*http.Response, modules.Response, error)
}

// modulePermissions are the permissions a module is told the caller
// holds, when they do.
var modulePermissions = map[string][]authz.Permission{
	modules.AccessWorkflow:          {authz.AccessRequestsRead, authz.AccessRequestsConfigure},
	modules.SecretsAutopilot:        {authz.AccountsRead, authz.SecretsWrite},
	modules.InfrastructureDiscovery: {authz.AssetsRead, authz.AssetsWrite, authz.AccountsRead, authz.AccountsWrite},
	modules.ComplianceCenter:        {authz.ComplianceRead, authz.ComplianceManage, authz.RecordingsExport},
	modules.OperationsHA:            {authz.InstallOperationsRead, authz.InstallOperationsManage},
	modules.SecurityIntelligence:    {authz.SecurityRead, authz.SecurityManage},
}

// moduleAnswer is a module's answer, or a problem, written as it is. It
// is the response of every forwarded operation.
type moduleAnswer struct {
	status int
	body   []byte
}

func problemAnswer(p apigen.Problem) moduleAnswer {
	b, _ := json.Marshal(p)
	return moduleAnswer{status: p.Status, body: b}
}

func (m moduleAnswer) write(w http.ResponseWriter) error {
	w.Header().Set("Cache-Control", "no-store")
	if m.status == http.StatusNoContent {
		w.WriteHeader(m.status)
		return nil
	}
	ct := "application/json"
	if m.status >= 400 {
		ct = "application/problem+json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(m.status)
	_, err := w.Write(m.body)
	return err
}

func moduleUnavailable() moduleAnswer {
	return problemAnswer(newProblem(http.StatusServiceUnavailable, "MODULE_UNAVAILABLE", "Module unavailable",
		"The premium module cannot be reached. Access already granted is not affected."))
}

// moduleCall is one forwarded operation.
type moduleCall struct {
	org          uuid.UUID
	module       string
	method, path string
	query        url.Values
	body         any
	// write: the operation needs the module entitled now.
	write bool
	// need: the caller must hold one of these permissions (none: any
	// member).
	need []authz.Permission
	// ok: the statuses of the contract, passed through.
	ok []int
	// accept: the media type of a 200 answer that is a file rather than
	// JSON (empty: JSON).
	accept string
}

// prepare checks the caller and the entitlement of call; refused is the
// answer when the call must not be sent.
func (s *Server) prepare(ctx context.Context, call moduleCall) (mc modules.Caller, who caller, refused *moduleAnswer, err error) {
	refuse := func(m moduleAnswer) (modules.Caller, caller, *moduleAnswer, error) { return mc, who, &m, nil }
	c, err := s.caller(ctx, call.org)
	if err != nil {
		return mc, who, nil, err
	}
	// A member of the organization only: an installation administrator
	// who is not a member asks nothing of a module in it.
	if c.missing || !c.inOrg.Has(authz.OrgRead) {
		return refuse(problemAnswer(errNotFound))
	}
	if len(call.need) > 0 && !slices.ContainsFunc(call.need, c.inOrg.Has) {
		return refuse(problemAnswer(errForbidden))
	}
	if call.write {
		if s.License == nil {
			return refuse(problemAnswer(notEntitled()))
		}
		st, err := s.License.State(ctx)
		if err != nil {
			return mc, who, nil, err
		}
		if !st.Entitled(call.module) {
			return refuse(problemAnswer(notEntitled()))
		}
	}
	if s.Modules == nil || !s.Modules.Configured(call.module) {
		return refuse(moduleUnavailable())
	}
	mc = modules.Caller{Org: call.org, User: c.user.ID, Username: c.user.Username, Permissions: []string{}}
	for _, p := range modulePermissions[call.module] {
		if c.inOrg.Has(p) {
			mc.Permissions = append(mc.Permissions, string(p))
		}
	}
	return mc, c, nil, nil
}

// forward checks the caller and the entitlement, then sends the call.
func (s *Server) forward(ctx context.Context, call moduleCall) (moduleAnswer, error) {
	mc, _, refused, err := s.prepare(ctx, call)
	if err != nil {
		return moduleAnswer{}, err
	}
	if refused != nil {
		return *refused, nil
	}
	res, err := s.Modules.DoAs(ctx, call.module, call.method, call.path, call.query, mc, call.body, call.accept)
	if errors.Is(err, modules.ErrUnavailable) {
		s.Log.WarnContext(ctx, "premium module unavailable", "module", call.module, "error", err.Error())
		return moduleUnavailable(), nil
	} else if err != nil {
		return moduleAnswer{}, err
	}
	if !slices.Contains(call.ok, res.Status) {
		s.Log.WarnContext(ctx, "premium module answered outside its contract", "module", call.module, "status", res.Status)
		return moduleUnavailable(), nil
	}
	return moduleAnswer{status: res.Status, body: res.Body}, nil
}

func notEntitled() apigen.Problem {
	return newProblem(http.StatusForbidden, "MODULE_NOT_ENTITLED", "Module not entitled",
		"The license does not entitle this premium module now. Access already granted is not affected.")
}

// pageQuery is the query of a paged list.
func pageQuery(limit *apigen.Limit, cursor *apigen.Cursor) url.Values {
	q := url.Values{}
	if limit != nil {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if cursor != nil {
		q.Set("cursor", *cursor)
	}
	return q
}

// Statuses of the forwarded operations.
var (
	readOK   = []int{http.StatusOK, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound}
	createOK = []int{http.StatusCreated, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
	changeOK = []int{http.StatusOK, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
	deleteOK = []int{http.StatusNoContent, http.StatusForbidden, http.StatusNotFound}
)

// ListModules implements GET /orgs/{orgId}/modules.
func (s *Server) ListModules(ctx context.Context, req apigen.ListModulesRequestObject) (apigen.ListModulesResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListModules404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	var entitled func(string) bool
	if s.License != nil {
		st, err := s.License.State(ctx)
		if err != nil {
			return nil, err
		}
		entitled = st.Entitled
	}
	out := apigen.ModuleList{Items: []apigen.ModuleState{}}
	for _, id := range modules.Known {
		out.Items = append(out.Items, apigen.ModuleState{Id: apigen.ModuleStateId(id),
			Entitled: entitled != nil && entitled(id), Configured: s.Modules != nil && s.Modules.Configured(id)})
	}
	return apigen.ListModules200JSONResponse(out), nil
}

func requestPath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/access-requests/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// aw is a call to Access Workflow in org; {org} in path is replaced.
func aw(org uuid.UUID, method, path string) moduleCall {
	return moduleCall{org: org, module: modules.AccessWorkflow, method: method,
		path: "/orgs/" + org.String() + path[len("/orgs/{org}"):], query: url.Values{}}
}

// ListAccessRequests implements GET /orgs/{orgId}/access-requests.
func (s *Server) ListAccessRequests(ctx context.Context, req apigen.ListAccessRequestsRequestObject) (apigen.ListAccessRequestsResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, "/orgs/{org}/access-requests")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.View != nil {
		call.query.Set("view", string(*req.Params.View))
	}
	if req.Params.Status != nil {
		call.query.Set("status", string(*req.Params.Status))
	}
	call.ok = readOK
	return s.forward(ctx, call)
}

// CreateAccessRequest implements POST /orgs/{orgId}/access-requests.
func (s *Server) CreateAccessRequest(ctx context.Context, req apigen.CreateAccessRequestRequestObject) (apigen.CreateAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, "/orgs/{org}/access-requests")
	call.body, call.write, call.ok = req.Body, true, createOK
	return s.forward(ctx, call)
}

// GetAccessRequest implements GET /orgs/{orgId}/access-requests/{requestId}.
func (s *Server) GetAccessRequest(ctx context.Context, req apigen.GetAccessRequestRequestObject) (apigen.GetAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, requestPath(req.RequestId, ""))
	call.ok = readOK
	return s.forward(ctx, call)
}

func decisionBody(b *apigen.AccessRequestDecision) apigen.AccessRequestDecision {
	if b == nil {
		return apigen.AccessRequestDecision{}
	}
	return *b
}

// ApproveAccessRequest implements POST .../access-requests/{requestId}/approve.
func (s *Server) ApproveAccessRequest(ctx context.Context, req apigen.ApproveAccessRequestRequestObject) (apigen.ApproveAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, requestPath(req.RequestId, "approve"))
	call.body, call.write, call.ok = apigen.AccessRequestApprove{}, true, changeOK
	if req.Body != nil {
		call.body = *req.Body
	}
	return s.forward(ctx, call)
}

// DenyAccessRequest implements POST .../access-requests/{requestId}/deny.
func (s *Server) DenyAccessRequest(ctx context.Context, req apigen.DenyAccessRequestRequestObject) (apigen.DenyAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, requestPath(req.RequestId, "deny"))
	call.body, call.write, call.ok = decisionBody(req.Body), true, changeOK
	return s.forward(ctx, call)
}

// CancelAccessRequest implements POST .../access-requests/{requestId}/cancel:
// open after the license's expiry.
func (s *Server) CancelAccessRequest(ctx context.Context, req apigen.CancelAccessRequestRequestObject) (apigen.CancelAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, requestPath(req.RequestId, "cancel"))
	call.body, call.ok = apigen.AccessRequestDecision{}, changeOK
	return s.forward(ctx, call)
}

// RevokeAccessRequest implements POST .../access-requests/{requestId}/revoke:
// open after the license's expiry.
func (s *Server) RevokeAccessRequest(ctx context.Context, req apigen.RevokeAccessRequestRequestObject) (apigen.RevokeAccessRequestResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, requestPath(req.RequestId, "revoke"))
	call.body, call.ok = decisionBody(req.Body), changeOK
	return s.forward(ctx, call)
}

// ListAccessRequestTargets implements GET /orgs/{orgId}/access-request-targets.
func (s *Server) ListAccessRequestTargets(ctx context.Context, req apigen.ListAccessRequestTargetsRequestObject) (apigen.ListAccessRequestTargetsResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, "/orgs/{org}/access-request-targets")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.Q != nil {
		call.query.Set("q", *req.Params.Q)
	}
	call.ok = readOK
	return s.forward(ctx, call)
}

var workflowReaders = []authz.Permission{authz.AccessRequestsRead, authz.AccessRequestsConfigure}

// ListApprovalWorkflows implements GET /orgs/{orgId}/approval-workflows.
func (s *Server) ListApprovalWorkflows(ctx context.Context, req apigen.ListApprovalWorkflowsRequestObject) (apigen.ListApprovalWorkflowsResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, "/orgs/{org}/approval-workflows")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), workflowReaders, readOK
	return s.forward(ctx, call)
}

// CreateApprovalWorkflow implements POST /orgs/{orgId}/approval-workflows.
func (s *Server) CreateApprovalWorkflow(ctx context.Context, req apigen.CreateApprovalWorkflowRequestObject) (apigen.CreateApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, "/orgs/{org}/approval-workflows")
	call.body, call.write, call.need, call.ok = req.Body, true, []authz.Permission{authz.AccessRequestsConfigure}, createOK
	return s.forward(ctx, call)
}

func workflowPath(id uuid.UUID) string { return "/orgs/{org}/approval-workflows/" + id.String() }

// GetApprovalWorkflow implements GET /orgs/{orgId}/approval-workflows/{workflowId}.
func (s *Server) GetApprovalWorkflow(ctx context.Context, req apigen.GetApprovalWorkflowRequestObject) (apigen.GetApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, workflowPath(req.WorkflowId))
	call.need, call.ok = workflowReaders, readOK
	return s.forward(ctx, call)
}

// ReplaceApprovalWorkflow implements PUT /orgs/{orgId}/approval-workflows/{workflowId}.
func (s *Server) ReplaceApprovalWorkflow(ctx context.Context, req apigen.ReplaceApprovalWorkflowRequestObject) (apigen.ReplaceApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodPut, workflowPath(req.WorkflowId))
	call.body, call.write, call.need, call.ok = req.Body, true, []authz.Permission{authz.AccessRequestsConfigure}, changeOK
	return s.forward(ctx, call)
}

// DeleteApprovalWorkflow implements DELETE /orgs/{orgId}/approval-workflows/{workflowId}.
// Deleting removes no granted access: it stays open after expiry.
func (s *Server) DeleteApprovalWorkflow(ctx context.Context, req apigen.DeleteApprovalWorkflowRequestObject) (apigen.DeleteApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodDelete, workflowPath(req.WorkflowId))
	call.need, call.ok = []authz.Permission{authz.AccessRequestsConfigure}, deleteOK
	return s.forward(ctx, call)
}

// SaveApprovalWorkflowDraft implements PUT .../approval-workflows/{workflowId}/draft.
func (s *Server) SaveApprovalWorkflowDraft(ctx context.Context, req apigen.SaveApprovalWorkflowDraftRequestObject) (apigen.SaveApprovalWorkflowDraftResponseObject, error) {
	call := aw(req.OrgId, http.MethodPut, workflowPath(req.WorkflowId)+"/draft")
	call.body, call.write, call.need, call.ok = req.Body, true, []authz.Permission{authz.AccessRequestsConfigure}, readOK
	return s.forward(ctx, call)
}

// DiscardApprovalWorkflowDraft implements DELETE .../approval-workflows/{workflowId}/draft:
// open after expiry, like deleting.
func (s *Server) DiscardApprovalWorkflowDraft(ctx context.Context, req apigen.DiscardApprovalWorkflowDraftRequestObject) (apigen.DiscardApprovalWorkflowDraftResponseObject, error) {
	call := aw(req.OrgId, http.MethodDelete, workflowPath(req.WorkflowId)+"/draft")
	call.need, call.ok = []authz.Permission{authz.AccessRequestsConfigure}, readOK
	return s.forward(ctx, call)
}

// PublishApprovalWorkflow implements POST .../approval-workflows/{workflowId}/publish.
func (s *Server) PublishApprovalWorkflow(ctx context.Context, req apigen.PublishApprovalWorkflowRequestObject) (apigen.PublishApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, workflowPath(req.WorkflowId)+"/publish")
	call.write, call.need, call.ok = true, []authz.Permission{authz.AccessRequestsConfigure}, changeOK
	return s.forward(ctx, call)
}

// ListApprovalWorkflowVersions implements GET .../approval-workflows/{workflowId}/versions.
func (s *Server) ListApprovalWorkflowVersions(ctx context.Context, req apigen.ListApprovalWorkflowVersionsRequestObject) (apigen.ListApprovalWorkflowVersionsResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, workflowPath(req.WorkflowId)+"/versions")
	call.need, call.ok = workflowReaders, readOK
	return s.forward(ctx, call)
}

// SimulateApprovalWorkflow implements POST .../approval-workflows/{workflowId}/simulate:
// it records nothing, so it stays open after expiry.
func (s *Server) SimulateApprovalWorkflow(ctx context.Context, req apigen.SimulateApprovalWorkflowRequestObject) (apigen.SimulateApprovalWorkflowResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, workflowPath(req.WorkflowId)+"/simulate")
	call.body, call.need, call.ok = req.Body, workflowReaders, changeOK
	return s.forward(ctx, call)
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitListAccessRequestsResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitCreateAccessRequestResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetAccessRequestResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitApproveAccessRequestResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDenyAccessRequestResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitCancelAccessRequestResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitRevokeAccessRequestResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListAccessRequestTargetsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListApprovalWorkflowsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitReplaceApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitSaveApprovalWorkflowDraftResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDiscardApprovalWorkflowDraftResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitPublishApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListApprovalWorkflowVersionsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitSimulateApprovalWorkflowResponse(w http.ResponseWriter) error {
	return m.write(w)
}
