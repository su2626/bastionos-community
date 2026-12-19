// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Account scans (ADR-0140): Infrastructure Discovery asks the core to
// list the local accounts of a host through one of its accounts, as a
// member holding accounts:write whom the access decision allows to
// connect to it; an SSH gateway makes the scan. The module reads what was
// found, never the credential used.

// AccountScanCreate is the body of POST account-scans.
type AccountScanCreate struct {
	Account   uuid.UUID `json:"account_id"`
	User      uuid.UUID `json:"user_id"`
	Reference string    `json:"reference"`
}

// AccountScan is a scan as the module reads it.
type AccountScan struct {
	ID        uuid.UUID              `json:"id"`
	AccountID uuid.UUID              `json:"account_id"`
	AssetID   uuid.UUID              `json:"asset_id"`
	UserID    uuid.UUID              `json:"user_id"`
	Reference string                 `json:"reference"`
	Status    string                 `json:"status"`
	Reason    string                 `json:"reason,omitempty"`
	Found     []connect.FoundAccount `json:"found,omitempty"`
	CreatedAt time.Time              `json:"created_at"`
	StartedAt *time.Time             `json:"started_at,omitempty"`
	EndedAt   *time.Time             `json:"ended_at,omitempty"`
}

func toAccountScan(a connect.AccountScan) AccountScan {
	return AccountScan{ID: a.ID, AccountID: a.Account, AssetID: a.Asset, UserID: a.RequestedBy, Reference: a.Reference, Status: a.Status,
		Reason: a.Reason, Found: a.Found, CreatedAt: a.CreatedAt, StartedAt: a.StartedAt, EndedAt: a.EndedAt}
}

func (h *Handler) createAccountScan(w http.ResponseWriter, r *http.Request, c call) {
	var in AccountScanCreate
	if !decode(w, r, &in) {
		return
	}
	if h.frozen(w, r) {
		return
	}
	if in.Account == uuid.Nil || in.User == uuid.Nil || in.Reference == "" || len(in.Reference) > 128 ||
		strings.ContainsFunc(in.Reference, unicode.IsControl) {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Scans == nil || h.Authz == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	ctx := r.Context()
	// A scan signs in on a target: only while the license entitles it.
	ok, err := h.License.Entitled(ctx, c.module)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, "MODULE_NOT_ENTITLED")
		return
	}
	user, err := iam.New(h.DB).GetUser(ctx, in.User)
	if errors.Is(err, iam.ErrNotFound) {
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	} else if err != nil {
		h.internal(w, r, err)
		return
	}
	perms, err := h.Authz.Permissions(ctx, c.org, user)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !perms.Has(authz.AccountsWrite) {
		fail(w, http.StatusForbidden, "USER_NOT_ALLOWED")
		return
	}
	sc, err := h.Scans.BeginAccountScan(ctx, c.org, in.Account, user, c.module, in.Reference)
	var denied *connect.DeniedError
	switch {
	case errors.As(err, &denied):
		write(w, http.StatusForbidden, struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		}{"ACCESS_DENIED", denied.Reason})
	case errors.Is(err, connect.ErrTargetNotFound), errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case errors.Is(err, connect.ErrScanOpen):
		fail(w, http.StatusConflict, "SCAN_IN_PROGRESS")
	case errors.Is(err, connect.ErrNotScannable):
		fail(w, http.StatusConflict, "NOT_SCANNABLE")
	case errors.Is(err, iam.ErrInvalid):
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
	case errors.Is(err, connect.ErrScansUnavailable):
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusCreated, toAccountScan(sc))
	}
}

func (h *Handler) getAccountScan(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Scans == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	sc, err := h.Scans.ModuleAccountScan(r.Context(), c.org, id, c.module)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusOK, toAccountScan(sc))
	}
}
