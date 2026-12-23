// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package gatewayapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
)

// SSHKeyRequest names a user and an SSH public key (ADR-0161). To
// /ssh-key/check, the key is one an SSH client offers: nothing is proved
// yet. To /ssh-key/login, the gateway has verified the client's signature
// with it on this connection: like the password it would have carried, that
// is the gateway's word.
type SSHKeyRequest struct {
	Username string `json:"username"`
	// PublicKey is in SSH wire format.
	PublicKey     []byte `json:"public_key"`
	ClientAddress string `json:"client_address"`
	// RelayID is the access relay the user came through (ADR-0043).
	RelayID string `json:"relay_id,omitempty"`
}

// TargetsRequest asks what a session's user may open a shell on.
type TargetsRequest struct {
	Session       string `json:"session"`
	ClientAddress string `json:"client_address"`
	RelayID       string `json:"relay_id,omitempty"`
}

// TargetsResponse lists, by asset name in each organization, the accounts
// the user may open a shell with now. It is a view: the connection is
// decided again, and audited, when it is asked for.
type TargetsResponse struct {
	Items []TargetItem `json:"items"`
	// Truncated: there are more than what one answer holds.
	Truncated bool `json:"truncated,omitempty"`
}

// TargetItem is one account of an asset.
type TargetItem struct {
	Org      string `json:"org"`
	OrgName  string `json:"org_name"`
	Asset    string `json:"asset"`
	Address  string `json:"address"`
	Account  string `json:"account"`
	Protocol string `json:"protocol"` // ssh or telnet
	Platform string `json:"platform"`
	// Folder is the path of the asset's node, names joined by "/"; empty
	// at the top.
	Folder string `json:"folder,omitempty"`
	// Remarks is the asset's description, on one line, cut to maxRemarks.
	Remarks string `json:"remarks,omitempty"`
}

// maxTargetsBytes bounds the items of a TargetsResponse, as JSON: a gateway
// reads answers of at most 1 MiB.
const maxTargetsBytes = 1000 << 10

// maxRemarks is how many characters of a description the menu gets: they
// are repeated for each account.
const maxRemarks = 300

// remarks is an asset's description on one line, cut to maxRemarks.
func remarks(description string) string {
	text := []rune(strings.Join(strings.Fields(description), " "))
	if len(text) > maxRemarks {
		text = append(text[:maxRemarks-1], '…')
	}
	return string(text)
}

// findKey reads an SSHKeyRequest and finds the user and their key; a user
// or a key that is not known answers INVALID_CREDENTIALS, without telling
// which. When it reports false, it has answered.
func (h *Handler) findKey(w http.ResponseWriter, r *http.Request) (req SSHKeyRequest, u iam.User, k sshkey.Key, c auth.Client, ok bool) {
	if _, ok = h.gateway(w, r); !ok {
		return
	}
	if ok = decode(w, r, &req); !ok {
		return
	}
	c, _, ok = clientOf(req.ClientAddress)
	key, err := ssh.ParsePublicKey(req.PublicKey)
	if !ok || err != nil || req.Username == "" || len(req.RelayID) > 64 {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		ok = false
		return
	}
	ok = false
	if h.SSHKeys == nil || h.Users == nil {
		fail(w, http.StatusUnauthorized, CodeInvalidCredentials, "")
		return
	}
	if u, err = h.Users.GetUserByUsername(r.Context(), req.Username); err == nil {
		k, err = h.SSHKeys.Find(r.Context(), u.ID, key)
	}
	switch {
	case errors.Is(err, iam.ErrNotFound), errors.Is(err, sshkey.ErrNotFound):
		fail(w, http.StatusUnauthorized, CodeInvalidCredentials, "")
	case err != nil:
		h.internal(w, err)
	default:
		ok = true
	}
	return
}

// sshKeyCheck tells whether a key an SSH client offers is one of the
// user's, so that the client signs with it. It opens nothing and is not
// audited: clients offer every key they hold, in turn.
func (h *Handler) sshKeyCheck(w http.ResponseWriter, r *http.Request) {
	if _, _, _, _, ok := h.findKey(w, r); ok {
		write(w, http.StatusNoContent, nil)
	}
}

// sshKeyLogin opens a session for a user who proved to the gateway that
// they hold their key.
func (h *Handler) sshKeyLogin(w http.ResponseWriter, r *http.Request) {
	req, u, k, c, ok := h.findKey(w, r)
	if !ok || !h.throughRelay(w, r, req.RelayID, auth.MethodSSHKey, req.Username, &c) {
		return
	}
	cookie, p, err := h.Auth.LoginKey(r.Context(), u, map[string]any{"ssh_key": k.Name, "fingerprint": k.Fingerprint}, c)
	if err == nil {
		if err := h.SSHKeys.Used(r.Context(), k.ID, c.Address); err != nil {
			h.Log.Warn("could not record the use of an SSH key", "ssh_key_id", k.ID, "error", err.Error())
		}
	}
	h.signedIn(w, r, cookie, p, err)
}

// sessionOf authenticates a session that finished signing in, through its
// relay. When it reports false, it has answered.
func (h *Handler) sessionOf(w http.ResponseWriter, r *http.Request, req *TargetsRequest) (p auth.Principal, addr netip.Addr, relay uuid.UUID, ok bool) {
	if _, ok = h.gateway(w, r); !ok {
		return
	}
	if ok = decode(w, r, req); !ok {
		return
	}
	if _, addr, ok = clientOf(req.ClientAddress); !ok {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	p, err := h.Auth.AuthenticateGateway(r.Context(), req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated), err == nil && p.MFA != auth.MFAComplete:
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return p, addr, relay, false
	case err != nil:
		h.internal(w, err)
		return p, addr, relay, false
	}
	through, ok := h.sessionRelay(w, r, p, req.RelayID)
	if ok && through != nil {
		relay = through.Org
	}
	return p, addr, relay, ok
}

// sessionInUse keeps the session of the terminal menu from expiring while
// its user works on a target opened from it.
func (h *Handler) sessionInUse(w http.ResponseWriter, r *http.Request) {
	var req TargetsRequest
	if _, _, _, ok := h.sessionOf(w, r, &req); ok {
		write(w, http.StatusNoContent, nil)
	}
}

// targets lists what the terminal menu offers (ADR-0161).
func (h *Handler) targets(w http.ResponseWriter, r *http.Request) {
	var req TargetsRequest
	p, addr, relayOrg, ok := h.sessionOf(w, r, &req)
	if !ok {
		return
	}
	if h.Access == nil || h.Users == nil {
		fail(w, http.StatusServiceUnavailable, CodeUnavailable, "")
		return
	}
	ctx := r.Context()
	orgs := []uuid.UUID{relayOrg}
	if relayOrg == uuid.Nil {
		var err error
		if orgs, err = h.Users.UserOrganizations(ctx, p.User.ID); err != nil {
			h.internal(w, err)
			return
		}
	}
	out := TargetsResponse{Items: []TargetItem{}}
	size := 0
	now := time.Now()
	for _, id := range orgs {
		org, err := h.Users.GetOrganization(ctx, id)
		if err != nil {
			h.internal(w, err)
			return
		}
		for _, protocol := range []string{"ssh", "telnet"} {
			t, err := h.Access.TargetsFor(ctx, id, p.User.ID, addr, now, protocol)
			if err != nil {
				h.internal(w, err)
				return
			}
			out.Truncated = out.Truncated || t.Truncated
			folders := t.Folders()
			for _, a := range t.Assets {
				if protocol == "telnet" && slices.Contains(a.Protocols, "ssh") {
					continue // reached by SSH (connect.Request.Telnet)
				}
				for _, ac := range a.Accounts {
					if !slices.Contains(ac.Actions, access.ActionConnect) {
						continue
					}
					it := TargetItem{Org: org.Slug, OrgName: org.DisplayName, Asset: a.Name, Address: a.Address, Account: ac.Username, Protocol: protocol,
						Platform: a.Platform, Folder: folders[a.Node], Remarks: remarks(a.Description)}
					b, err := json.Marshal(it)
					if err != nil {
						h.internal(w, err)
						return
					}
					size += len(b) + 1
					if size > maxTargetsBytes {
						out.Truncated = true
						write(w, http.StatusOK, out)
						return
					}
					out.Items = append(out.Items, it)
				}
			}
		}
	}
	write(w, http.StatusOK, out)
}
