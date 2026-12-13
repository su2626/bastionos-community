// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"context"
	"net/http"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What Access Workflow needs to notify (premium ADR-0010): the members of
// users and groups with their e-mail, secrets kept in OpenBao for it, and
// the console's public address for the links of its messages.

// ModuleSecrets is the KV store of module secrets (vault.KV).
type ModuleSecrets interface {
	Write(ctx context.Context, path string, data map[string]any) (int, error)
	Read(ctx context.Context, path string, version int) (map[string]any, error)
	DestroyAll(ctx context.Context, path string) error
}

// Member is an active member as a module sees them, with the e-mail
// address the core knows ("" when none).
type Member struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Email       string    `json:"email"`
}

// MembersRequest names users and groups.
type MembersRequest struct {
	Users  []uuid.UUID `json:"users"`
	Groups []uuid.UUID `json:"groups"`
}

// maxMembers bounds an answer of members/resolve.
const maxMembers = 500

// resolveMembers returns the active members among users and the active
// members of the active groups, of an active organization.
func (h *Handler) resolveMembers(w http.ResponseWriter, r *http.Request, c call) {
	var in MembersRequest
	if !decode(w, r, &in) {
		return
	}
	if len(in.Users) > 200 || len(in.Groups) > 200 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if in.Users == nil {
		in.Users = []uuid.UUID{}
	}
	if in.Groups == nil {
		in.Groups = []uuid.UUID{}
	}
	out := []Member{}
	err := h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT u.id, u.username, u.display_name, coalesce(u.email, '')
			FROM org_members m JOIN users u ON u.id = m.user_id JOIN organizations o ON o.id = m.org_id
			WHERE m.org_id = $1 AND u.status = 'active' AND o.status = 'active'
			  AND (u.id = ANY($2) OR EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id
			    WHERE gm.org_id = $1 AND gm.user_id = u.id AND g.status = 'active' AND g.id = ANY($3)))
			ORDER BY u.username LIMIT $4`, c.org, in.Users, in.Groups, maxMembers)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
			var m Member
			err := r.Scan(&m.ID, &m.Username, &m.DisplayName, &m.Email)
			return m, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if out == nil {
		out = []Member{}
	}
	write(w, http.StatusOK, map[string]any{"items": out})
}

var secretName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ModuleSecretPath is where a module keeps a secret of org, inside the
// KV mount: under the organization, so that the control plane's policy
// covers it and deleting the organization's secrets removes it.
func ModuleSecretPath(org uuid.UUID, module, name string) string {
	return "orgs/" + org.String() + "/modules/" + module + "/" + name
}

// SecretBody is a module secret: string values, 8 KiB at most.
type SecretBody struct {
	Data map[string]string `json:"data"`
}

func (h *Handler) secretPath(w http.ResponseWriter, r *http.Request, c call) (string, bool) {
	name := r.PathValue("name")
	if !secretName.MatchString(name) {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return "", false
	}
	if h.Secrets == nil {
		fail(w, http.StatusServiceUnavailable, "VAULT_UNAVAILABLE")
		return "", false
	}
	return ModuleSecretPath(c.org, c.module, name), true
}

func (h *Handler) putSecret(w http.ResponseWriter, r *http.Request, c call) {
	path, ok := h.secretPath(w, r, c)
	if !ok {
		return
	}
	var in SecretBody
	if !decode(w, r, &in) {
		return
	}
	size := 0
	data := map[string]any{}
	for k, v := range in.Data {
		size += len(k) + len(v)
		data[k] = v
	}
	if len(in.Data) == 0 || len(in.Data) > 8 || size > 8<<10 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if _, err := h.Secrets.Write(r.Context(), path, data); err != nil {
		h.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getSecret(w http.ResponseWriter, r *http.Request, c call) {
	path, ok := h.secretPath(w, r, c)
	if !ok {
		return
	}
	d, err := h.Secrets.Read(r.Context(), path, 0)
	if err != nil {
		// A missing secret and an unreadable one look the same from the
		// KV client: both are « not found » to the module, logged here.
		h.Log.WarnContext(r.Context(), "module secret not read", "module", c.module, "error", err.Error())
		fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	out := SecretBody{Data: map[string]string{}}
	for k, v := range d {
		if s, ok := v.(string); ok {
			out.Data[k] = s
		}
	}
	write(w, http.StatusOK, out)
}

func (h *Handler) deleteSecret(w http.ResponseWriter, r *http.Request, c call) {
	path, ok := h.secretPath(w, r, c)
	if !ok {
		return
	}
	if err := h.Secrets.DestroyAll(r.Context(), path); err != nil {
		h.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// console answers the address members reach the console at
// (BASTION_PUBLIC_URL), "" when unset.
func (h *Handler) console(w http.ResponseWriter, _ *http.Request, _ call) {
	write(w, http.StatusOK, map[string]string{"public_url": h.PublicURL})
}
