// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Live monitoring (ADR-0036): the SSH gateway that holds a connection
// redeems a monitor ticket, then asks at each heartbeat whether the view
// may go on, and reports its end.

// CodeConnectionElsewhere is a monitor ticket redeemed by a gateway that
// does not hold the connection; CodeConnectionEnded, one whose connection
// is no longer open.
const (
	CodeConnectionElsewhere = "CONNECTION_ELSEWHERE"
	CodeConnectionEnded     = "CONNECTION_ENDED"
)

// MonitorRequest redeems a monitor ticket.
type MonitorRequest struct {
	Ticket string `json:"ticket"`
}

// Monitor is a live view the gateway may show.
type Monitor struct {
	ID           uuid.UUID `json:"id"`
	OrgID        uuid.UUID `json:"org_id"`
	ConnectionID uuid.UUID `json:"connection_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	// RelayURL is where the replica that holds the connection is reached,
	// when it is not the caller (ADR-0038).
	RelayURL string `json:"relay_url,omitempty"`
}

// MonitorHeartbeatResponse says whether the view may go on, and if not
// why: connection_ended or monitor_revoked.
type MonitorHeartbeatResponse struct {
	Continue bool   `json:"continue"`
	Reason   string `json:"reason,omitempty"`
}

func (h *Handler) registerMonitors(mux *http.ServeMux) {
	mux.HandleFunc("POST "+Prefix+"/monitors", h.monitor)
	mux.HandleFunc("POST "+Prefix+"/monitors/{id}/heartbeat", h.monitorHeartbeat)
	mux.HandleFunc("POST "+Prefix+"/monitors/{id}/end", h.monitorEnd)
	mux.HandleFunc("POST "+Prefix+"/views/relay", h.relayView)
}

// watcher returns the watcher of m when they may still watch: their
// console session is open with its second factor, and they hold
// sessions:monitor in the organization over the connection's user
// (ADR-0069), or installation-wide write.
func (h *Handler) watcher(ctx context.Context, m connect.Monitor) (iam.User, bool, error) {
	if h.Authz == nil {
		return iam.User{}, false, nil
	}
	p, err := h.Auth.AuthenticateSession(ctx, m.Session)
	if errors.Is(err, auth.ErrUnauthenticated) {
		return iam.User{}, false, nil
	} else if err != nil {
		return iam.User{}, false, err
	}
	if p.MFA != auth.MFAComplete || p.User.ID != m.User {
		return p.User, false, nil
	}
	in, err := h.Authz.Permissions(ctx, m.Org, p.User)
	if err != nil {
		return p.User, false, err
	}
	install, err := h.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return p.User, false, err
	}
	if install.Has(authz.InstallOrgsWrite) {
		return p.User, true, nil
	}
	if !in.Has(authz.SessionsMonitor) {
		return p.User, false, nil
	}
	// Still within the watcher's supervision scope (ADR-0069): a link
	// removed, or a group left, ends the view at the next heartbeat.
	// Installation administrators and auditors see every organization, as
	// in the console API.
	if install.Has(authz.InstallOrgsRead) || install.Has(authz.InstallAuditRead) {
		return p.User, true, nil
	}
	scope, err := h.Authz.Oversight(ctx, m.Org, p.User.ID)
	if err != nil || scope.All {
		return p.User, scope.All, err
	}
	owner, err := h.Connect.Owner(ctx, m.Org, m.Connection)
	if errors.Is(err, connect.ErrNotFound) {
		return p.User, false, nil
	}
	return p.User, err == nil && scope.Covers(owner), err
}

func (h *Handler) monitor(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway)
	if !ok {
		return
	}
	var req MonitorRequest
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	inst, _ := replica(r)
	m, err := h.Connect.RedeemMonitor(ctx, req.Ticket, connect.Caller{Gateway: gw, Instance: inst})
	switch {
	case errors.Is(err, connect.ErrTicketInvalid):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case errors.Is(err, connect.ErrMonitorElsewhere):
		fail(w, http.StatusConflict, CodeConnectionElsewhere, "")
		return
	case errors.Is(err, connect.ErrState):
		fail(w, http.StatusConflict, CodeConnectionEnded, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	u, allowed, err := h.watcher(ctx, m)
	if err != nil || !allowed {
		if cerr := h.Connect.CancelMonitor(context.WithoutCancel(ctx), m, "monitor_revoked"); cerr != nil {
			h.Log.Warn("monitor not cancelled", "monitor_id", m.ID, "error", cerr.Error())
		}
		if err != nil {
			h.internal(w, err)
			return
		}
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	if err := h.Connect.StartMonitor(ctx, m, u); err != nil {
		h.internal(w, err)
		return
	}
	write(w, http.StatusOK, Monitor{ID: m.ID, OrgID: m.Org, ConnectionID: m.Connection, ExpiresAt: m.ExpiresAt, RelayURL: m.Relay})
}

// monitorOf reads the view a request is about; open is false when its
// connection ended, which ends the view too.
func (h *Handler) monitorOf(w http.ResponseWriter, r *http.Request, v *StateRequest, ended bool) (m connect.Monitor, open, ok bool) {
	gw, id, ok := h.connectionOf(w, r, v, mtls.SSHGateway)
	if !ok {
		return m, false, false
	}
	m, err := h.Connect.GetMonitor(r.Context(), v.OrgID, id, gw, ended)
	switch {
	case errors.Is(err, connect.ErrMonitorNotFound):
		fail(w, http.StatusNotFound, CodeState, "")
		return m, false, false
	case errors.Is(err, connect.ErrState):
		return m, false, true
	case err != nil:
		h.internal(w, err)
		return m, false, false
	}
	return m, true, true
}

func (h *Handler) monitorHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	m, open, ok := h.monitorOf(w, r, &req, false)
	if !ok {
		return
	}
	if !open {
		write(w, http.StatusOK, MonitorHeartbeatResponse{Reason: "connection_ended"})
		return
	}
	_, allowed, err := h.watcher(r.Context(), m)
	if err != nil {
		h.internal(w, err)
		return
	}
	if !allowed {
		write(w, http.StatusOK, MonitorHeartbeatResponse{Reason: "monitor_revoked"})
		return
	}
	write(w, http.StatusOK, MonitorHeartbeatResponse{Continue: true})
}

func (h *Handler) monitorEnd(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	m, _, ok := h.monitorOf(w, r, &req, true)
	if !ok {
		return
	}
	u := iam.User{ID: m.User}
	if p, err := h.Auth.AuthenticateSession(r.Context(), m.Session); err == nil {
		u = p.User
	}
	if err := h.Connect.EndMonitor(context.WithoutCancel(r.Context()), m, u, req.Reason); err != nil {
		h.internal(w, err)
		return
	}
	write(w, http.StatusNoContent, nil)
}
