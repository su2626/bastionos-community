// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Site connectors (ADR-0042). The SSH gateway receives the links: it asks
// who a token belongs to, has the connector's host key checked, and reports
// the links it holds.

// Connectors is what the gateway API needs of the connector store
// (inventory.Store).
type Connectors interface {
	AttachConnector(ctx context.Context, token string) (inventory.ConnectorLink, error)
	TrustConnectorKey(ctx context.Context, org, id uuid.UUID, gateway, key, address string) error
	ConnectorsSeen(ctx context.Context, instance string, links []inventory.ConnectorSeen) ([]inventory.ConnectorSeen, error)
}

// ConnectorAttachRequest presents the token a connector sent on a new link.
type ConnectorAttachRequest struct {
	Token string `json:"token"`
}

// ConnectorLink is the connector a token belongs to.
type ConnectorLink struct {
	ID           uuid.UUID `json:"id"`
	OrgID        uuid.UUID `json:"org_id"`
	Name         string    `json:"name"`
	TokenVersion int       `json:"token_version"`
	// HostKey is the key the connector must present; absent on its first
	// link, whose key the gateway reports to have it trusted.
	HostKey string `json:"host_key,omitempty"`
}

// ConnectorHostKeyRequest reports the host key a connector presented, from
// the address it dialled from.
type ConnectorHostKeyRequest struct {
	OrgID   uuid.UUID `json:"org_id"`
	ID      uuid.UUID `json:"id"`
	Key     string    `json:"key"`
	Address string    `json:"address"`
}

// ConnectorSeen is one link a gateway replica holds.
type ConnectorSeen struct {
	OrgID        uuid.UUID `json:"org_id"`
	ID           uuid.UUID `json:"id"`
	TokenVersion int       `json:"token_version"`
	Address      string    `json:"address,omitempty"`
}

// ConnectorsSeenRequest lists the links a gateway replica holds.
type ConnectorsSeenRequest struct {
	Links []ConnectorSeen `json:"links"`
}

// ConnectorsSeenResponse names the links to drop: their connector is
// disabled, deleted, or was given a new token.
type ConnectorsSeenResponse struct {
	Drop []ConnectorSeen `json:"drop"`
}

// maxConnectorLinks bounds one report.
const maxConnectorLinks = 1000

func (h *Handler) connectors(w http.ResponseWriter, r *http.Request, v any) (string, bool) {
	gw, ok := h.gateway(w, r)
	if !ok {
		return "", false
	}
	if h.Connectors == nil {
		fail(w, http.StatusNotFound, CodeConnectorToken, "")
		return "", false
	}
	return gw, decode(w, r, v)
}

func (h *Handler) connectorAttach(w http.ResponseWriter, r *http.Request) {
	var req ConnectorAttachRequest
	gw, ok := h.connectors(w, r, &req)
	if !ok {
		return
	}
	l, err := h.Connectors.AttachConnector(r.Context(), req.Token)
	switch {
	case errors.Is(err, inventory.ErrConnectorToken):
		h.Log.Info("connector token refused", "gateway", gw)
		fail(w, http.StatusUnauthorized, CodeConnectorToken, "")
	case err != nil:
		h.internal(w, err)
	default:
		write(w, http.StatusOK, ConnectorLink{ID: l.ID, OrgID: l.Org, Name: l.Name, TokenVersion: l.TokenVersion, HostKey: l.HostKey})
	}
}

func (h *Handler) connectorHostKey(w http.ResponseWriter, r *http.Request) {
	var req ConnectorHostKeyRequest
	gw, ok := h.connectors(w, r, &req)
	if !ok {
		return
	}
	_, addr, valid := clientOf(req.Address)
	if !valid {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	err := h.Connectors.TrustConnectorKey(r.Context(), req.OrgID, req.ID, gw, req.Key, addr.String())
	switch {
	case err == nil:
		write(w, http.StatusNoContent, nil)
	case errors.Is(err, inventory.ErrConnectorKey):
		h.Log.Warn("connector refused: host key mismatch", "connector_id", req.ID, "org_id", req.OrgID, "client_address", addr.String())
		fail(w, http.StatusConflict, CodeHostKeyMismatch, "")
	case errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusUnauthorized, CodeConnectorToken, "")
	case errors.Is(err, iam.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
	default:
		h.internal(w, err)
	}
}

func (h *Handler) connectorsSeen(w http.ResponseWriter, r *http.Request) {
	var req ConnectorsSeenRequest
	if _, ok := h.connectors(w, r, &req); !ok {
		return
	}
	if len(req.Links) > maxConnectorLinks {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	inst, _ := replica(r)
	links := make([]inventory.ConnectorSeen, 0, len(req.Links))
	for _, l := range req.Links {
		address := ""
		if _, a, ok := clientOf(l.Address); ok {
			address = a.String()
		}
		links = append(links, inventory.ConnectorSeen{Org: l.OrgID, ID: l.ID, TokenVersion: l.TokenVersion, Address: address})
	}
	drop, err := h.Connectors.ConnectorsSeen(r.Context(), inst, links)
	if err != nil {
		h.internal(w, err)
		return
	}
	out := ConnectorsSeenResponse{Drop: []ConnectorSeen{}}
	for _, l := range drop {
		out.Drop = append(out.Drop, ConnectorSeen{OrgID: l.Org, ID: l.ID, TokenVersion: l.TokenVersion})
	}
	write(w, http.StatusOK, out)
}
