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

// Infrastructure Discovery's operations (ADR-0078), forwarded like the
// other modules'. Saving a source, reading it, ignoring and importing
// items need the module entitled now; listing, and deleting a source
// (which deletes its credential), stay open after expiry.

// discovery is a call to Infrastructure Discovery in org; {org} in path
// is replaced.
func discovery(org uuid.UUID, method, path string) moduleCall {
	return moduleCall{org: org, module: modules.InfrastructureDiscovery, method: method,
		path: "/orgs/" + org.String() + path[len("/orgs/{org}"):], query: url.Values{}}
}

var (
	discoveryReaders = []authz.Permission{authz.AssetsRead, authz.AssetsWrite}
	discoveryWriters = []authz.Permission{authz.AssetsWrite}
	// syncOK: a sync starts and is followed in the syncs.
	syncOK = []int{http.StatusAccepted, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
)

func sourcePath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/discovery-sources/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// ListDiscoverySources implements GET /orgs/{orgId}/discovery-sources.
func (s *Server) ListDiscoverySources(ctx context.Context, req apigen.ListDiscoverySourcesRequestObject) (apigen.ListDiscoverySourcesResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/discovery-sources")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), discoveryReaders, readOK
	return s.forward(ctx, call)
}

// CreateDiscoverySource implements POST /orgs/{orgId}/discovery-sources.
func (s *Server) CreateDiscoverySource(ctx context.Context, req apigen.CreateDiscoverySourceRequestObject) (apigen.CreateDiscoverySourceResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, "/orgs/{org}/discovery-sources")
	call.body, call.write, call.need, call.ok = req.Body, true, discoveryWriters, createOK
	return s.forward(ctx, call)
}

// GetDiscoverySource implements GET /orgs/{orgId}/discovery-sources/{sourceId}.
func (s *Server) GetDiscoverySource(ctx context.Context, req apigen.GetDiscoverySourceRequestObject) (apigen.GetDiscoverySourceResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, sourcePath(req.SourceId, ""))
	call.need, call.ok = discoveryReaders, readOK
	return s.forward(ctx, call)
}

// ReplaceDiscoverySource implements PUT /orgs/{orgId}/discovery-sources/{sourceId}.
func (s *Server) ReplaceDiscoverySource(ctx context.Context, req apigen.ReplaceDiscoverySourceRequestObject) (apigen.ReplaceDiscoverySourceResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPut, sourcePath(req.SourceId, ""))
	call.body, call.write, call.need, call.ok = req.Body, true, discoveryWriters, changeOK
	return s.forward(ctx, call)
}

// DeleteDiscoverySource implements DELETE /orgs/{orgId}/discovery-sources/{sourceId}:
// open after the license's expiry.
func (s *Server) DeleteDiscoverySource(ctx context.Context, req apigen.DeleteDiscoverySourceRequestObject) (apigen.DeleteDiscoverySourceResponseObject, error) {
	call := discovery(req.OrgId, http.MethodDelete, sourcePath(req.SourceId, ""))
	call.need, call.ok = discoveryWriters, deleteOK
	return s.forward(ctx, call)
}

// SyncDiscoverySource implements POST .../discovery-sources/{sourceId}/sync.
func (s *Server) SyncDiscoverySource(ctx context.Context, req apigen.SyncDiscoverySourceRequestObject) (apigen.SyncDiscoverySourceResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, sourcePath(req.SourceId, "sync"))
	call.write, call.need, call.ok = true, discoveryWriters, syncOK
	return s.forward(ctx, call)
}

// ListDiscoveryItems implements GET /orgs/{orgId}/discovery-items.
func (s *Server) ListDiscoveryItems(ctx context.Context, req apigen.ListDiscoveryItemsRequestObject) (apigen.ListDiscoveryItemsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/discovery-items")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.SourceId != nil {
		call.query.Set("source_id", req.Params.SourceId.String())
	}
	if req.Params.State != nil {
		call.query.Set("state", string(*req.Params.State))
	}
	if req.Params.Q != nil {
		call.query.Set("q", *req.Params.Q)
	}
	call.need, call.ok = discoveryReaders, readOK
	return s.forward(ctx, call)
}

// ImportDiscoveryItems implements POST /orgs/{orgId}/discovery-items/import.
func (s *Server) ImportDiscoveryItems(ctx context.Context, req apigen.ImportDiscoveryItemsRequestObject) (apigen.ImportDiscoveryItemsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, "/orgs/{org}/discovery-items/import")
	call.body, call.write, call.need, call.ok = req.Body, true, discoveryWriters, readOK
	return s.forward(ctx, call)
}

// IgnoreDiscoveryItems implements POST /orgs/{orgId}/discovery-items/ignore.
func (s *Server) IgnoreDiscoveryItems(ctx context.Context, req apigen.IgnoreDiscoveryItemsRequestObject) (apigen.IgnoreDiscoveryItemsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodPost, "/orgs/{org}/discovery-items/ignore")
	call.body, call.write, call.need, call.ok = req.Body, true, discoveryWriters, readOK
	return s.forward(ctx, call)
}

// ListDiscoverySyncs implements GET /orgs/{orgId}/discovery-syncs.
func (s *Server) ListDiscoverySyncs(ctx context.Context, req apigen.ListDiscoverySyncsRequestObject) (apigen.ListDiscoverySyncsResponseObject, error) {
	call := discovery(req.OrgId, http.MethodGet, "/orgs/{org}/discovery-syncs")
	call.query = pageQuery(req.Params.Limit, req.Params.Cursor)
	if req.Params.SourceId != nil {
		call.query.Set("source_id", req.Params.SourceId.String())
	}
	call.need, call.ok = discoveryReaders, readOK
	return s.forward(ctx, call)
}

// The forwarded operations' response objects.
func (m moduleAnswer) VisitListDiscoverySourcesResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateDiscoverySourceResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetDiscoverySourceResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitReplaceDiscoverySourceResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteDiscoverySourceResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitSyncDiscoverySourceResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListDiscoveryItemsResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitImportDiscoveryItemsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitIgnoreDiscoveryItemsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitListDiscoverySyncsResponse(w http.ResponseWriter) error { return m.write(w) }
