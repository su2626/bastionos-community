// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Relayed live views (ADR-0038): another replica of the SSH gateway
// redeemed a view of a connection this replica holds, and asks it to serve
// the view. The holder checks the view here before it does.

// RelayRequest names a view: kind "monitor" or "join", and its ID.
type RelayRequest struct {
	OrgID uuid.UUID `json:"org_id"`
	Kind  string    `json:"kind"`
	ID    uuid.UUID `json:"id"`
}

// RelayedView is what the holder serves: the connection, until when, and
// for a join the invitee whose keys it passes on.
type RelayedView struct {
	ConnectionID uuid.UUID  `json:"connection_id"`
	ExpiresAt    time.Time  `json:"expires_at"`
	GuestID      *uuid.UUID `json:"guest_id,omitempty"`
}

func (h *Handler) relayView(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway)
	if !ok {
		return
	}
	var req RelayRequest
	if !decode(w, r, &req) {
		return
	}
	inst, _ := replica(r)
	v, err := h.Connect.RelayView(r.Context(), req.OrgID, req.Kind, req.ID, connect.Caller{Gateway: gw, Instance: inst})
	switch {
	case errors.Is(err, connect.ErrNotFound), errors.Is(err, connect.ErrMonitorElsewhere):
		fail(w, http.StatusNotFound, CodeState, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	out := RelayedView{ConnectionID: v.Connection, ExpiresAt: v.ExpiresAt}
	if v.Guest != uuid.Nil {
		out.GuestID = &v.Guest
	}
	write(w, http.StatusOK, out)
}
