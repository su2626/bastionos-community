// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/leases"
)

// LeasePath is where a Community gateway takes, renews and releases its
// instance lease (ADR-0114).
const LeasePath = Prefix + "/lease"

// CodeSingleInstance means that another instance of the gateway holds the lease.
const CodeSingleInstance = "SINGLE_INSTANCE"

// Leases holds the instance leases (leases.Store).
type Leases interface {
	Take(ctx context.Context, kind, holder string) error
	Release(ctx context.Context, kind, holder string) error
}

// LeaseRequest takes or renews the caller's lease, or releases it.
type LeaseRequest struct {
	Holder  string `json:"holder"`
	Release bool   `json:"release,omitempty"`
}

func (h *Handler) lease(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway, mtls.DBGateway)
	if !ok {
		return
	}
	var req LeaseRequest
	if !decode(w, r, &req) {
		return
	}
	if h.Leases == nil {
		// The Enterprise build runs replicas (ADR-0114).
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// The lease is the kind's, named by the caller's identity, not by
	// what it sends.
	kind := "db-gateway"
	if isKind(gw, mtls.SSHGateway) {
		kind = "ssh-gateway"
	}
	holder := strings.TrimSpace(req.Holder)
	var err error
	if req.Release {
		err = h.Leases.Release(r.Context(), kind, holder)
	} else {
		err = h.Leases.Take(r.Context(), kind, holder)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, lease.ErrHeld):
		h.Log.Warn("a second gateway instance refused: Community runs one instance of each service", "kind", kind, "holder", holder)
		fail(w, http.StatusConflict, CodeSingleInstance, lease.ErrHeld.Error())
	case errors.Is(err, leases.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
	default:
		h.internal(w, err)
	}
}
