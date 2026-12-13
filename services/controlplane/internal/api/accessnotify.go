// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// Notification channels of Access Workflow (premium ADR-0010): forwarded
// like the module's other operations. Configuring needs the module
// entitled; reading does not.

var configureRequests = []authz.Permission{authz.AccessRequestsConfigure}

func channelPath(id uuid.UUID, action string) string {
	p := "/orgs/{org}/notification-channels/" + id.String()
	if action != "" {
		p += "/" + action
	}
	return p
}

// testOK: a test answers how it went, never a refusal of the channel.
var testOK = []int{http.StatusOK, http.StatusForbidden, http.StatusNotFound}

// ListAccessNotificationChannels implements GET /orgs/{orgId}/access-notification-channels.
func (s *Server) ListAccessNotificationChannels(ctx context.Context, req apigen.ListAccessNotificationChannelsRequestObject) (apigen.ListAccessNotificationChannelsResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, "/orgs/{org}/notification-channels")
	call.need, call.ok = workflowReaders, readOK
	return s.forward(ctx, call)
}

// CreateAccessNotificationChannel implements POST /orgs/{orgId}/access-notification-channels.
func (s *Server) CreateAccessNotificationChannel(ctx context.Context, req apigen.CreateAccessNotificationChannelRequestObject) (apigen.CreateAccessNotificationChannelResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, "/orgs/{org}/notification-channels")
	call.body, call.write, call.need, call.ok = req.Body, true, configureRequests, createOK
	return s.forward(ctx, call)
}

// GetAccessNotificationChannel implements GET /orgs/{orgId}/access-notification-channels/{channelId}.
func (s *Server) GetAccessNotificationChannel(ctx context.Context, req apigen.GetAccessNotificationChannelRequestObject) (apigen.GetAccessNotificationChannelResponseObject, error) {
	call := aw(req.OrgId, http.MethodGet, channelPath(req.ChannelId, ""))
	call.need, call.ok = workflowReaders, readOK
	return s.forward(ctx, call)
}

// ReplaceAccessNotificationChannel implements PUT /orgs/{orgId}/access-notification-channels/{channelId}.
func (s *Server) ReplaceAccessNotificationChannel(ctx context.Context, req apigen.ReplaceAccessNotificationChannelRequestObject) (apigen.ReplaceAccessNotificationChannelResponseObject, error) {
	call := aw(req.OrgId, http.MethodPut, channelPath(req.ChannelId, ""))
	call.body, call.write, call.need, call.ok = req.Body, true, configureRequests, changeOK
	return s.forward(ctx, call)
}

// DeleteAccessNotificationChannel implements DELETE /orgs/{orgId}/access-notification-channels/{channelId}:
// open after the license's expiry, like deleting a workflow.
func (s *Server) DeleteAccessNotificationChannel(ctx context.Context, req apigen.DeleteAccessNotificationChannelRequestObject) (apigen.DeleteAccessNotificationChannelResponseObject, error) {
	call := aw(req.OrgId, http.MethodDelete, channelPath(req.ChannelId, ""))
	call.need, call.ok = configureRequests, deleteOK
	return s.forward(ctx, call)
}

// TestAccessNotificationChannel implements POST .../access-notification-channels/{channelId}/test.
func (s *Server) TestAccessNotificationChannel(ctx context.Context, req apigen.TestAccessNotificationChannelRequestObject) (apigen.TestAccessNotificationChannelResponseObject, error) {
	call := aw(req.OrgId, http.MethodPost, channelPath(req.ChannelId, "test"))
	call.write, call.need, call.ok = true, configureRequests, testOK
	return s.forward(ctx, call)
}

func (m moduleAnswer) VisitListAccessNotificationChannelsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateAccessNotificationChannelResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetAccessNotificationChannelResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitReplaceAccessNotificationChannelResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitDeleteAccessNotificationChannelResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitTestAccessNotificationChannelResponse(w http.ResponseWriter) error {
	return m.write(w)
}
