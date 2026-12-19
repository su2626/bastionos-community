// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// Account scans (ADR-0140): an SSH gateway claims the scans Infrastructure
// Discovery asked for, as grants of mode scan decided for the member each
// runs as, lists the local accounts of the target with a fixed read-only
// command and reports them on the connection.

// maxScanBody bounds a scan's report: MaxFoundAccounts accounts.
const maxScanBody = 4 << 20

// ScanGrant is the scan a grant of mode scan makes.
type ScanGrant struct {
	ID uuid.UUID `json:"id"`
}

// AccountScanClaimRequest asks for a scan waiting for a gateway, waiting
// at most WaitSeconds (0 to MaxRotationWait); the rest is as for
// ConnectionRequest.
type AccountScanClaimRequest struct {
	WaitSeconds     int  `json:"wait_seconds"`
	EnforcesActions bool `json:"enforces_actions"`
	Jumps           bool `json:"jumps,omitempty"`
	Connectors      bool `json:"connectors,omitempty"`
	SSHCertificates bool `json:"ssh_certificates,omitempty"`
}

// AccountScanRequest reports what the scan of a connection of mode scan
// found: succeeded with the accounts, or failed with a reason.
type AccountScanRequest struct {
	OrgID    uuid.UUID              `json:"org_id"`
	Outcome  string                 `json:"outcome"`
	Reason   string                 `json:"reason,omitempty"`
	Accounts []connect.FoundAccount `json:"accounts,omitempty"`
}

// claimAccountScan hands the gateway the oldest scan waiting, as a grant
// of mode scan, or 204 when none came within the wait.
func (h *Handler) claimAccountScan(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway)
	inst, peer := replica(r)
	if !ok {
		return
	}
	var req AccountScanClaimRequest
	if !decode(w, r, &req) {
		return
	}
	if req.WaitSeconds < 0 || req.WaitSeconds > MaxRotationWait {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	deadline := time.Now().Add(time.Duration(req.WaitSeconds) * time.Second)
	for {
		c, found, err := h.Connect.ClaimAccountScan(ctx, connect.Request{Gateway: gw, Instance: inst, Peer: peer,
			EnforcesActions: req.EnforcesActions, Jumps: req.Jumps, Connectors: req.Connectors, SSHCertificates: req.SSHCertificates})
		if err != nil {
			h.internal(w, err)
			return
		}
		if found {
			h.Log.Info("account scan claimed", "scan_id", c.Scan.ID, "org_id", c.Scan.Org, "gateway", gw)
			h.grantResultScan(w, gw, c.Scan.RequestedBy, c.Grant, nil, connect.ModeScan, nil, &ScanGrant{ID: c.Scan.ID})
			return
		}
		left := time.Until(deadline)
		if left <= 0 {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(time.Second, left)):
		}
	}
}

// accountScanResult records what the scan of a connection of mode scan
// found.
func (h *Handler) accountScanResult(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	// A host may list thousands of accounts: a larger body than other
	// reports.
	var req AccountScanRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxScanBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	// Recorded even when the gateway's request was cancelled.
	ctx := context.WithoutCancel(r.Context())
	h.stateResult(w, h.Connect.AccountScanResult(ctx, req.OrgID, id, gw, req.Outcome, req.Reason, req.Accounts))
}
