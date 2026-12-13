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
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Session sharing (ADR-0037): the SSH gateway that holds a connection
// redeems an invitee's ticket, asks at each heartbeat whether the join
// may go on and in which mode, and reports its end.

// CodeShareEnded is a ticket whose invitation was revoked or expired.
const CodeShareEnded = "SHARE_ENDED"

// ShareRequest redeems a share ticket.
type ShareRequest struct {
	Ticket string `json:"ticket"`
}

// ShareJoin is a join the gateway may serve. Mode is what the invitee may
// do now: observe, or control (type in the session); ControlRefused says
// the owner granted control but the invitee's own access does not allow
// it.
type ShareJoin struct {
	ID             uuid.UUID `json:"id"`
	OrgID          uuid.UUID `json:"org_id"`
	ConnectionID   uuid.UUID `json:"connection_id"`
	UserID         uuid.UUID `json:"user_id"`
	Username       string    `json:"username"`
	Mode           string    `json:"mode"`
	ControlRefused bool      `json:"control_refused,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	// RelayURL: as Monitor.RelayURL.
	RelayURL string `json:"relay_url,omitempty"`
}

// ShareHeartbeatResponse says whether the join may go on, in which mode,
// and if not why: share_revoked, share_expired, connection_ended or
// access_revoked.
type ShareHeartbeatResponse struct {
	Continue       bool   `json:"continue"`
	Mode           string `json:"mode,omitempty"`
	ControlRefused bool   `json:"control_refused,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

func (h *Handler) registerShares(mux *http.ServeMux) {
	mux.HandleFunc("POST "+Prefix+"/shares", h.share)
	mux.HandleFunc("POST "+Prefix+"/shares/{id}/heartbeat", h.shareHeartbeat)
	mux.HandleFunc("POST "+Prefix+"/shares/{id}/end", h.shareEnd)
}

// invitee returns the invitee of j when they may still take part: their
// console session is open with its second factor and they still belong
// to the organization. mode is what they may do: control only when the
// owner granted it and their own access allows connecting to the account.
func (h *Handler) invitee(ctx context.Context, j connect.ShareJoin) (u iam.User, allowed bool, mode string, refused bool, err error) {
	if j.Guest {
		return h.guest(ctx, j)
	}
	p, err := h.Auth.AuthenticateSession(ctx, j.Session)
	if errors.Is(err, auth.ErrUnauthenticated) {
		return iam.User{}, false, "", false, nil
	} else if err != nil {
		return iam.User{}, false, "", false, err
	}
	if p.MFA != auth.MFAComplete || p.User.ID != j.User {
		return p.User, false, "", false, nil
	}
	member, err := h.Connect.IsMember(ctx, j.User, j.Org)
	if err != nil || !member {
		return p.User, false, "", false, err
	}
	if j.Mode != connect.ShareControl {
		return p.User, true, connect.ShareObserve, false, nil
	}
	client, err := h.Connect.JoinClient(ctx, j)
	if err != nil {
		return p.User, false, "", false, err
	}
	may, err := h.Connect.MayControl(ctx, j.Org, j.User, j.Account, j.Connection, client)
	if err != nil {
		return p.User, false, "", false, err
	}
	if !may {
		return p.User, true, connect.ShareObserve, true, nil
	}
	return p.User, true, connect.ShareControl, false, nil
}

func (h *Handler) share(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway)
	if !ok {
		return
	}
	var req ShareRequest
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	inst, _ := replica(r)
	j, err := h.Connect.RedeemShare(ctx, req.Ticket, connect.Caller{Gateway: gw, Instance: inst})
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
	case errors.Is(err, connect.ErrShareEnded):
		fail(w, http.StatusConflict, CodeShareEnded, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	u, allowed, mode, refused, err := h.invitee(ctx, j)
	if err != nil || !allowed {
		if cerr := h.Connect.CancelShareJoin(context.WithoutCancel(ctx), j, connect.ShareEndAccess); cerr != nil {
			h.Log.Warn("share join not cancelled", "join_id", j.ID, "error", cerr.Error())
		}
		if err != nil {
			h.internal(w, err)
			return
		}
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	if err := h.Connect.StartShareJoin(ctx, j, u, mode); err != nil {
		h.internal(w, err)
		return
	}
	write(w, http.StatusOK, ShareJoin{ID: j.ID, OrgID: j.Org, ConnectionID: j.Connection, UserID: u.ID, Username: u.Username,
		Mode: mode, ControlRefused: refused, ExpiresAt: j.ExpiresAt, RelayURL: j.Relay})
}

// shareJoinOf reads the join a request is about.
func (h *Handler) shareJoinOf(w http.ResponseWriter, r *http.Request, v *StateRequest, ended bool) (connect.ShareJoin, bool) {
	gw, id, ok := h.connectionOf(w, r, v, mtls.SSHGateway)
	if !ok {
		return connect.ShareJoin{}, false
	}
	j, err := h.Connect.GetShareJoin(r.Context(), v.OrgID, id, gw, ended)
	switch {
	case errors.Is(err, connect.ErrMonitorNotFound):
		fail(w, http.StatusNotFound, CodeState, "")
		return j, false
	case err != nil:
		h.internal(w, err)
		return j, false
	}
	return j, true
}

func (h *Handler) shareHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	j, ok := h.shareJoinOf(w, r, &req, false)
	if !ok {
		return
	}
	if j.Ended != "" {
		write(w, http.StatusOK, ShareHeartbeatResponse{Reason: j.Ended})
		return
	}
	_, allowed, mode, refused, err := h.invitee(r.Context(), j)
	if err != nil {
		h.internal(w, err)
		return
	}
	if !allowed {
		write(w, http.StatusOK, ShareHeartbeatResponse{Reason: connect.ShareEndAccess})
		return
	}
	write(w, http.StatusOK, ShareHeartbeatResponse{Continue: true, Mode: mode, ControlRefused: refused})
}

func (h *Handler) shareEnd(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	j, ok := h.shareJoinOf(w, r, &req, true)
	if !ok {
		return
	}
	u := iam.User{ID: j.User}
	if j.Guest {
		u = iam.User{ID: j.Share, Username: j.GuestName}
	} else if p, err := h.Auth.AuthenticateSession(r.Context(), j.Session); err == nil {
		u = p.User
	}
	if err := h.Connect.EndShareJoin(context.WithoutCancel(r.Context()), j, u, req.Reason); err != nil {
		h.internal(w, err)
		return
	}
	write(w, http.StatusNoContent, nil)
}

// guest is invitee for a guest who joined through a link (ADR-0123): no
// console session, no membership, no access of their own. They take part
// while the organization allows guest links, and control only when the
// user granted it and the organization lets guests have it. The user
// stands for them by the invitation's ID, which the gateway attributes
// their keys to.
func (h *Handler) guest(ctx context.Context, j connect.ShareJoin) (u iam.User, allowed bool, mode string, refused bool, err error) {
	u = iam.User{ID: j.Share, Username: j.GuestName + " (guest)"}
	policy, err := h.Connect.GuestPolicy(ctx, j.Org)
	if err != nil || policy == connect.GuestOff {
		return u, false, "", false, err
	}
	if j.Mode != connect.ShareControl {
		return u, true, connect.ShareObserve, false, nil
	}
	if policy != connect.GuestControl {
		return u, true, connect.ShareObserve, true, nil
	}
	return u, true, connect.ShareControl, false, nil
}
