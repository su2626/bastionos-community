// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Access relays (ADR-0043). The relay entry dials out to the relays: it
// asks which, and reports the links it holds.

// Relays is what the gateway API needs of the relay store
// (inventory.Store).
type Relays interface {
	RelaysSync(ctx context.Context, instance string, states []inventory.RelayState) ([]inventory.RelayTarget, error)
}

// RelayState is what an entry replica reports of a relay it dials.
type RelayState struct {
	ID          uuid.UUID `json:"id"`
	Connected   bool      `json:"connected"`
	Connections int       `json:"connections"`
	// KeyMismatch: the relay presented another key than the declared one.
	KeyMismatch bool `json:"key_mismatch,omitempty"`
}

// RelaysSyncRequest lists the relays an entry replica dials.
type RelaysSyncRequest struct {
	Relays []RelayState `json:"relays"`
}

// RelayTarget is a relay the entry must dial, and the only key it accepts
// there.
type RelayTarget struct {
	ID      uuid.UUID `json:"id"`
	OrgID   uuid.UUID `json:"org_id"`
	Name    string    `json:"name"`
	Address string    `json:"address"`
	HostKey string    `json:"host_key"`
}

// RelaysSyncResponse lists every relay to dial: the entry ends its links
// to any other.
type RelaysSyncResponse struct {
	Relays []RelayTarget `json:"relays"`
}

// One report holds every relay the entry dials: it is bounded apart.
const (
	maxRelayStates = 5000
	maxRelaysBody  = 1 << 20
)

func (h *Handler) relaysSync(w http.ResponseWriter, r *http.Request) {
	id, ok := h.gatewayOf(w, r, mtls.Entry)
	if !ok {
		return
	}
	if h.Relays == nil {
		fail(w, http.StatusNotFound, CodeBadRequest, "")
		return
	}
	var req RelaysSyncRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRelaysBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || len(req.Relays) > maxRelayStates {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	inst, _ := replica(r)
	if inst == "" {
		inst = id
	}
	states := make([]inventory.RelayState, 0, len(req.Relays))
	for _, s := range req.Relays {
		states = append(states, inventory.RelayState{ID: s.ID, Connected: s.Connected, Connections: s.Connections, KeyMismatch: s.KeyMismatch})
	}
	targets, err := h.Relays.RelaysSync(r.Context(), inst, states)
	if err != nil {
		h.internal(w, err)
		return
	}
	out := RelaysSyncResponse{Relays: make([]RelayTarget, 0, len(targets))}
	for _, t := range targets {
		out.Relays = append(out.Relays, RelayTarget{ID: t.ID, OrgID: t.Org, Name: t.Name, Address: t.Address, HostKey: t.HostKey})
	}
	write(w, http.StatusOK, out)
}
