// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package moduleapi is what a premium module may ask of the control plane
// (ADR-0075), on the internal mTLS listener: module grants, the members
// and accounts its rules name, a catalog of requestable accounts, events
// in the audit chain, rotations (ADR-0077) and imported assets
// (ADR-0078). The caller is a module, identified by its
// certificate (spiffe://<domain>/module/<id>); each route is open to the
// modules that need it, and to nothing else.
package moduleapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Prefix is the path prefix of the module API.
const Prefix = "/module/v1"

// Entitlements tells whether the license entitles a module now.
type Entitlements interface {
	Entitled(ctx context.Context, module string) (bool, error)
}

// Handler serves the module API.
type Handler struct {
	DB      *store.DB
	Access  *access.Store
	License Entitlements
	Log     *slog.Logger
	// Peer returns the caller's verified SPIFFE ID (mtls.PeerID by default).
	Peer func(*http.Request) string
	// Now is the clock (time.Now by default).
	Now func() time.Time
	// Rotations makes the rotations Secrets Autopilot asks for (ADR-0077);
	// nil without OpenBao.
	Rotations Rotations
	// Scans makes the account scans Infrastructure Discovery asks for
	// (ADR-0140).
	Scans Scans
	// Authz reads a member's permissions.
	Authz Permissions
	// Inventory imports the assets of Infrastructure Discovery (ADR-0078).
	Inventory *inventory.Store
	// Roles removes the role bindings a recertification revokes
	// (ADR-0079).
	Roles Unbinder
	// Panic tells whether the installation is frozen (ADR-0046): a module
	// then grants, rotates and imports nothing; nil never freezes.
	Panic Freezes
	// Version is the control plane's, and Health and LicenseState read
	// this replica and the license for Operations & HA (ADR-0080).
	Version      string
	Health       Health
	LicenseState LicenseState
	// Secrets keeps module secrets in OpenBao (premium ADR-0010); nil
	// without OpenBao.
	Secrets ModuleSecrets
	// PublicURL is the console's address (BASTION_PUBLIC_URL), "" when
	// unset.
	PublicURL string
	// Recordings opens recordings for Compliance Center's video exports
	// and Scopes tells whose sessions a member oversees (ADR-0136); nil
	// refuses the exports.
	Recordings RecordingExporter
	Scopes     Overseer
}

// Freezes reads the installation's freeze (panicmode.Store).
type Freezes interface {
	InstallationFrozen(ctx context.Context) (*panicmode.Freeze, error)
}

// frozen refuses a change while the installation is frozen, and when the
// freeze cannot be read: it fails closed. Revoking and reading stay open.
func (h *Handler) frozen(w http.ResponseWriter, r *http.Request) bool {
	if h.Panic == nil {
		return false
	}
	f, err := h.Panic.InstallationFrozen(r.Context())
	if err != nil {
		h.internal(w, r, err)
		return true
	}
	if f != nil {
		fail(w, http.StatusLocked, "FROZEN")
		return true
	}
	return false
}

// Rotations begins and reads the rotations of a module (connect.Service).
type Rotations interface {
	BeginModuleRotation(ctx context.Context, org, account uuid.UUID, user iam.User, o inventory.RotationOptions) (inventory.Rotation, error)
	ModuleRotation(ctx context.Context, org, id uuid.UUID, module string) (inventory.Rotation, error)
}

// Scans begins and reads the account scans of a module (connect.Service).
type Scans interface {
	BeginAccountScan(ctx context.Context, org, account uuid.UUID, user iam.User, module, reference string) (connect.AccountScan, error)
	ModuleAccountScan(ctx context.Context, org, id uuid.UUID, module string) (connect.AccountScan, error)
}

// Permissions reads a member's permissions in an organization
// (authz.Service).
type Permissions interface {
	Permissions(ctx context.Context, org uuid.UUID, user iam.User) (authz.Set, error)
}

// routes: which modules may use each route.
var routes = map[string][]string{
	"grants":  {modules.AccessWorkflow},
	"users":   {modules.AccessWorkflow, modules.SecretsAutopilot, modules.ComplianceCenter},
	"account": {modules.AccessWorkflow, modules.SecretsAutopilot},
	"catalog": {modules.AccessWorkflow, modules.SecretsAutopilot, modules.InfrastructureDiscovery},
	"audit": {modules.AccessWorkflow, modules.SecretsAutopilot, modules.InfrastructureDiscovery, modules.ComplianceCenter, modules.OperationsHA,
		modules.SecurityIntelligence},
	"rotations":  {modules.SecretsAutopilot},
	"assets":     {modules.InfrastructureDiscovery},
	"scans":      {modules.InfrastructureDiscovery},
	"recertify":  {modules.ComplianceCenter},
	"evidence":   {modules.ComplianceCenter},
	"operations": {modules.OperationsHA},
	"security":   {modules.SecurityIntelligence},
	"members":    {modules.AccessWorkflow},
	"secrets":    {modules.AccessWorkflow, modules.ComplianceCenter},
	"recordings": {modules.ComplianceCenter},
	"console":    {modules.AccessWorkflow},
}

// Register mounts the routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	org := Prefix + "/orgs/{org}"
	mux.HandleFunc("POST "+org+"/grants", h.guard("grants", h.createGrant))
	mux.HandleFunc("GET "+org+"/grants", h.guard("grants", h.listGrants))
	mux.HandleFunc("DELETE "+org+"/grants/{id}", h.guard("grants", h.deleteGrant))
	mux.HandleFunc("GET "+org+"/users/{id}", h.guard("users", h.user))
	mux.HandleFunc("GET "+org+"/accounts/{id}", h.guard("account", h.account))
	mux.HandleFunc("POST "+org+"/catalog", h.guard("catalog", h.catalog))
	mux.HandleFunc("POST "+org+"/audit", h.guard("audit", h.audit))
	mux.HandleFunc("POST "+org+"/rotations", h.guard("rotations", h.createRotation))
	mux.HandleFunc("GET "+org+"/rotations/{id}", h.guard("rotations", h.getRotation))
	mux.HandleFunc("POST "+org+"/account-scans", h.guard("scans", h.createAccountScan))
	mux.HandleFunc("GET "+org+"/account-scans/{id}", h.guard("scans", h.getAccountScan))
	mux.HandleFunc("POST "+org+"/assets", h.guard("assets", h.importAsset))
	mux.HandleFunc("POST "+org+"/assets/lookup", h.guard("assets", h.lookupAssets))
	mux.HandleFunc("POST "+org+"/entitlements", h.guard("recertify", h.entitlements))
	mux.HandleFunc("POST "+org+"/entitlements/revoke", h.guard("recertify", h.revoke))
	mux.HandleFunc("GET "+org+"/evidence", h.guard("evidence", h.evidence))
	mux.HandleFunc("GET "+org+"/evidence/members", h.guard("evidence", h.evidenceMembers))
	mux.HandleFunc("GET "+org+"/evidence/access", h.guard("evidence", h.evidenceAccess))
	mux.HandleFunc("GET "+org+"/evidence/connections", h.guard("evidence", h.evidenceConnections))
	mux.HandleFunc("GET "+org+"/operations/state", h.guard("operations", h.operationsState))
	mux.HandleFunc("GET "+org+"/security/organizations", h.guard("security", h.securityOrganizations))
	mux.HandleFunc("GET "+org+"/security/activity", h.guard("security", h.securityActivity))
	mux.HandleFunc("GET "+org+"/security/accounts", h.guard("security", h.securityAccounts))
	mux.HandleFunc("POST "+org+"/members/resolve", h.guard("members", h.resolveMembers))
	mux.HandleFunc("GET "+org+"/secrets/{name}", h.guard("secrets", h.getSecret))
	mux.HandleFunc("PUT "+org+"/secrets/{name}", h.guard("secrets", h.putSecret))
	mux.HandleFunc("DELETE "+org+"/secrets/{name}", h.guard("secrets", h.deleteSecret))
	mux.HandleFunc("GET "+org+"/console", h.guard("console", h.console))
	mux.HandleFunc("GET "+org+"/recordings/{id}", h.guard("recordings", h.recordingSession))
	mux.HandleFunc("GET "+org+"/recordings/{id}/{channel}", h.guard("recordings", h.recordingStream))
}

// Error is the body of a refusal.
type Error struct {
	Code string `json:"code"`
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code string) { write(w, status, Error{Code: code}) }

const maxBody = 64 << 10

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return false
	}
	return true
}

type call struct {
	module string
	org    uuid.UUID
}

// guard identifies the calling module, checks that it may use route and
// reads the organization.
func (h *Handler) guard(route string, next func(http.ResponseWriter, *http.Request, call)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peer := h.Peer
		if peer == nil {
			peer = func(r *http.Request) string { return mtls.PeerID(r.TLS) }
		}
		u, err := url.Parse(peer(r))
		id, ok := "", false
		if err == nil && u.Scheme == "spiffe" {
			id, ok = strings.CutPrefix(u.Path, "/module/")
		}
		if !ok || !slices.Contains(routes[route], id) {
			fail(w, http.StatusForbidden, "FORBIDDEN")
			return
		}
		org, err := uuid.Parse(r.PathValue("org"))
		if err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		next(w, r, call{module: id, org: org})
	}
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) internal(w http.ResponseWriter, r *http.Request, err error) {
	h.Log.ErrorContext(r.Context(), "module api failed", "path", r.URL.Path, "error", err.Error())
	fail(w, http.StatusInternalServerError, "INTERNAL")
}

// Grant is a module grant as the module sees it.
type Grant struct {
	ID         uuid.UUID  `json:"id"`
	User       uuid.UUID  `json:"user_id"`
	Account    uuid.UUID  `json:"account_id"`
	Actions    []string   `json:"actions"`
	ValidFrom  *time.Time `json:"valid_from,omitempty"`
	ValidUntil time.Time  `json:"valid_until"`
	Reference  string     `json:"reference"`
}

func toGrant(p access.Policy) Grant {
	g := Grant{ID: p.ID, Actions: p.Actions, ValidFrom: p.ValidFrom, Reference: p.Reference}
	if len(p.Users) == 1 {
		g.User = p.Users[0]
	}
	if len(p.Accounts) == 1 {
		g.Account = p.Accounts[0]
	}
	if p.ValidUntil != nil {
		g.ValidUntil = *p.ValidUntil
	}
	return g
}

// GrantCreate is the body of POST grants.
type GrantCreate struct {
	User       uuid.UUID  `json:"user_id"`
	Account    uuid.UUID  `json:"account_id"`
	Actions    []string   `json:"actions"`
	ValidFrom  *time.Time `json:"valid_from,omitempty"`
	ValidUntil time.Time  `json:"valid_until"`
	Reference  string     `json:"reference"`
}

func (h *Handler) createGrant(w http.ResponseWriter, r *http.Request, c call) {
	var in GrantCreate
	if !decode(w, r, &in) {
		return
	}
	if h.frozen(w, r) {
		return
	}
	// A module grants access only while the license entitles it.
	ok, err := h.License.Entitled(r.Context(), c.module)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, "MODULE_NOT_ENTITLED")
		return
	}
	ctx := audit.WithActor(r.Context(), audit.Actor{Type: audit.ActorSystem, ID: modules.SPIFFEPath(c.module), Display: c.module})
	p, err := h.Access.CreateGrant(ctx, c.org, c.module, access.GrantInput{User: in.User, Account: in.Account,
		Actions: in.Actions, ValidFrom: in.ValidFrom, ValidUntil: in.ValidUntil, Reference: in.Reference}, h.now())
	switch {
	case errors.Is(err, iam.ErrInvalid):
		fail(w, http.StatusBadRequest, "INVALID_GRANT")
	case errors.Is(err, iam.ErrConflict):
		fail(w, http.StatusConflict, "GRANT_EXISTS")
	case errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusCreated, toGrant(p))
	}
}

// GrantPage is a page of grants.
type GrantPage struct {
	Items      []Grant `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

func (h *Handler) listGrants(w http.ResponseWriter, r *http.Request, c call) {
	p := iam.Page{Limit: 500}
	if cur := r.URL.Query().Get("cursor"); cur != "" {
		var err error
		if p.After, err = iam.DecodeCursor(cur); err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
	}
	gs, next, err := h.Access.Grants(r.Context(), c.org, c.module, h.now(), p)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	out := GrantPage{Items: []Grant{}, NextCursor: next}
	for _, g := range gs {
		out.Items = append(out.Items, toGrant(g))
	}
	write(w, http.StatusOK, out)
}

// deleteGrant revokes a grant: always open, entitled or not, so that
// access never outlives a license.
func (h *Handler) deleteGrant(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	ctx := audit.WithActor(r.Context(), audit.Actor{Type: audit.ActorSystem, ID: modules.SPIFFEPath(c.module), Display: c.module})
	err = h.Access.DeleteGrant(ctx, c.org, c.module, id)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// User is a member as a module sees them.
type User struct {
	ID          uuid.UUID   `json:"id"`
	Username    string      `json:"username"`
	DisplayName string      `json:"display_name"`
	Email       string      `json:"email,omitempty"`
	Active      bool        `json:"active"`
	Groups      []uuid.UUID `json:"groups"`
}

func (h *Handler) user(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	var u User
	err = h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(r.Context(), `SELECT u.id, u.username, u.display_name, coalesce(u.email, ''), u.status FROM org_members m JOIN users u ON u.id = m.user_id
			WHERE m.org_id = $1 AND m.user_id = $2`, c.org, id).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &status); err != nil {
			return err
		}
		var orgStatus string
		if err := tx.QueryRow(r.Context(), "SELECT status FROM organizations WHERE id = $1", c.org).Scan(&orgStatus); err != nil {
			return err
		}
		u.Active = status == "active" && orgStatus == "active"
		// Only active groups count: a disabled group approves nothing.
		rows, err := tx.Query(r.Context(), `SELECT g.id FROM group_members gm JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id
			WHERE gm.org_id = $1 AND gm.user_id = $2 AND g.status = 'active' ORDER BY g.id`, c.org, id)
		if err != nil {
			return err
		}
		u.Groups, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		if u.Groups == nil {
			u.Groups = []uuid.UUID{}
		}
		write(w, http.StatusOK, u)
	}
}

// Account is an account as a module sees it.
type Account struct {
	ID        uuid.UUID `json:"id"`
	Username  string    `json:"username"`
	AssetID   uuid.UUID `json:"asset_id"`
	AssetName string    `json:"asset_name"`
	// Platform is the asset's: linux, windows, postgresql...
	Platform  string   `json:"platform"`
	Active    bool     `json:"active"`
	Protocols []string `json:"protocols"`
	// CredentialType is the account's: password, key, token...
	CredentialType string `json:"credential_type"`
	// ServiceAccount: BastionOS's own account on the asset (ADR-0153),
	// which no person is given.
	ServiceAccount bool `json:"service_account"`
	// Nodes are the asset's node and every ancestor of it.
	Nodes []uuid.UUID `json:"nodes"`
}

const accountColumns = `ac.id, ac.username, a.id, a.name, a.platform, ac.status = 'active' AND a.status = 'active',
	coalesce((SELECT array_agg(p.protocol ORDER BY p.protocol) FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id), '{}'),
	ac.credential_type, ac.service_account`

func (h *Handler) account(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	var a Account
	err = h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		var node *uuid.UUID
		if err := tx.QueryRow(r.Context(), "SELECT "+accountColumns+`, a.node_id
			FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, c.org, id).Scan(&a.ID, &a.Username, &a.AssetID, &a.AssetName, &a.Platform, &a.Active, &a.Protocols, &a.CredentialType, &a.ServiceAccount, &node); err != nil {
			return err
		}
		a.Nodes = []uuid.UUID{}
		if node == nil {
			return nil
		}
		// UNION ends the walk even on a cycle.
		rows, err := tx.Query(r.Context(), `WITH RECURSIVE up(id, parent_id) AS (
				SELECT id, parent_id FROM nodes WHERE org_id = $1 AND id = $2
				UNION
				SELECT n.id, n.parent_id FROM nodes n JOIN up ON n.org_id = $1 AND n.id = up.parent_id
			) SELECT id FROM up ORDER BY id`, c.org, *node)
		if err != nil {
			return err
		}
		a.Nodes, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusOK, a)
	}
}

// Scope names accounts: every account when All, otherwise those listed,
// those of the assets listed, and those of the assets under the nodes
// listed (their subtrees).
type Scope struct {
	All      bool        `json:"all"`
	Nodes    []uuid.UUID `json:"nodes"`
	Assets   []uuid.UUID `json:"assets"`
	Accounts []uuid.UUID `json:"accounts"`
}

// CatalogRequest is the body of POST catalog.
type CatalogRequest struct {
	Scopes []Scope `json:"scopes"`
	Q      string  `json:"q"`
	Cursor string  `json:"cursor"`
	Limit  int     `json:"limit"`
	// CredentialType and Protocol, when set, keep only the accounts of
	// that credential type, on assets that offer that protocol.
	CredentialType string `json:"credential_type,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	// Platforms, when set, keeps only the accounts of assets of these
	// platforms (at most 20).
	Platforms []string `json:"platforms,omitempty"`
	// ServiceAccounts includes the service accounts (ADR-0153), left out
	// otherwise: no person is ever offered one.
	ServiceAccounts bool `json:"service_accounts,omitempty"`
}

// CatalogPage is a page of active accounts, by ID.
type CatalogPage struct {
	Items      []Account `json:"items"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

func (h *Handler) catalog(w http.ResponseWriter, r *http.Request, c call) {
	var in CatalogRequest
	if !decode(w, r, &in) {
		return
	}
	n := 0
	for _, s := range in.Scopes {
		n += len(s.Nodes) + len(s.Assets) + len(s.Accounts)
	}
	if len(in.Scopes) > 500 || n > 5000 || len([]rune(in.Q)) > 200 || strings.ContainsFunc(in.Q, unicode.IsControl) ||
		len(in.CredentialType) > 32 || len(in.Protocol) > 32 || len(in.Platforms) > 20 || slices.ContainsFunc(in.Platforms, func(p string) bool { return len(p) > 32 }) {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	limit := in.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var after uuid.UUID
	if in.Cursor != "" {
		var err error
		if after, err = iam.DecodeCursor(in.Cursor); err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
	}
	all := false
	var nodes, assets, accounts []uuid.UUID
	for _, s := range in.Scopes {
		all = all || s.All
		nodes, assets, accounts = append(nodes, s.Nodes...), append(assets, s.Assets...), append(accounts, s.Accounts...)
	}
	out := CatalogPage{Items: []Account{}}
	if !all && len(nodes)+len(assets)+len(accounts) == 0 {
		write(w, http.StatusOK, out)
		return
	}
	pattern := "%" + likeEscape(in.Q) + "%"
	platforms := in.Platforms
	if platforms == nil {
		platforms = []string{}
	}
	err := h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `WITH RECURSIVE down(id) AS (
				SELECT id FROM nodes WHERE org_id = $1 AND id = ANY($3)
				UNION
				SELECT n.id FROM nodes n JOIN down ON n.org_id = $1 AND n.parent_id = down.id
			)
			SELECT `+accountColumns+` FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.status = 'active' AND a.status = 'active' AND ac.id > $6
			  AND ($2 OR ac.id = ANY($5) OR a.id = ANY($4) OR a.node_id IN (SELECT id FROM down))
			  AND (a.name ILIKE $7 OR ac.username ILIKE $7)
			  AND ($9 = '' OR ac.credential_type = $9)
			  AND ($10 = '' OR EXISTS (SELECT 1 FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $10))
			  AND (cardinality($11::text[]) = 0 OR a.platform = ANY($11))
			  AND ($12 OR NOT ac.service_account)
			ORDER BY ac.id LIMIT $8`, c.org, all, nodes, assets, accounts, after, pattern, limit+1, in.CredentialType, in.Protocol, platforms,
			in.ServiceAccounts)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Account, error) {
			a := Account{Nodes: []uuid.UUID{}}
			err := row.Scan(&a.ID, &a.Username, &a.AssetID, &a.AssetName, &a.Platform, &a.Active, &a.Protocols, &a.CredentialType, &a.ServiceAccount)
			return a, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.NextCursor = iam.EncodeCursor(out.Items[len(out.Items)-1].ID)
	}
	write(w, http.StatusOK, out)
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

var eventName = regexp.MustCompile(`^[a-z0-9_]{1,40}(\.[a-z0-9_]{1,40}){0,3}$`)

// AuditEvent is the body of POST audit.
type AuditEvent struct {
	Event   string            `json:"event"`
	Actor   *AuditActor       `json:"actor,omitempty"`
	Target  map[string]string `json:"target,omitempty"`
	Outcome string            `json:"outcome"`
	Data    map[string]any    `json:"data,omitempty"`
}

// AuditActor is the member who acted, nil for the module itself.
type AuditActor struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

func (h *Handler) audit(w http.ResponseWriter, r *http.Request, c call) {
	var in AuditEvent
	if !decode(w, r, &in) {
		return
	}
	if !eventName.MatchString(in.Event) || (in.Outcome != audit.Success && in.Outcome != audit.Failure) || len(in.Target) > 20 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	actor := audit.Actor{Type: audit.ActorSystem, ID: modules.SPIFFEPath(c.module), Display: c.module}
	if in.Actor != nil {
		if in.Actor.ID == uuid.Nil || len(in.Actor.Name) > 256 {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		actor = audit.UserActor(in.Actor.ID, in.Actor.Name)
	}
	data := map[string]any{}
	for k, v := range in.Data {
		data[k] = v
	}
	data["module"] = c.module
	ev := audit.Event{
		Schema: "bastionos.audit." + strings.ReplaceAll(c.module, "-", "_") + "." + in.Event + "/v1",
		Org:    c.org, Actor: &actor, Target: in.Target, Outcome: in.Outcome, Data: data,
		CorrelationID: r.Header.Get(modules.HeaderRequestID),
	}
	err := h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error { return audit.Append(r.Context(), tx, ev) })
	if err != nil {
		// An event too large or malformed is the module's error.
		if strings.HasPrefix(err.Error(), "audit:") {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		h.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// Rotation is a rotation as Secrets Autopilot sees it: never a password.
type Rotation struct {
	ID        uuid.UUID  `json:"id"`
	Account   uuid.UUID  `json:"account_id"`
	User      uuid.UUID  `json:"user_id"`
	Status    string     `json:"status"`
	Reason    string     `json:"reason,omitempty"`
	Reference string     `json:"reference"`
	CreatedAt time.Time  `json:"created_at"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

func toRotation(r inventory.Rotation) Rotation {
	return Rotation{ID: r.ID, Account: r.Account, User: r.RequestedBy, Status: r.Status, Reason: r.Reason, Reference: r.Reference,
		CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, EndedAt: r.EndedAt}
}

// RotationCreate is the body of POST rotations: rotate the password of
// an account as a member, who must hold secrets:write and be allowed to
// connect to it now.
type RotationCreate struct {
	Account   uuid.UUID `json:"account_id"`
	User      uuid.UUID `json:"user_id"`
	Length    int       `json:"length,omitempty"`
	Reference string    `json:"reference"`
	// Via and Create push the secret through a privileged account of the
	// same asset, creating the account on the target first (ADR-0086).
	Via    uuid.UUID `json:"via_account_id,omitempty"`
	Create bool      `json:"create_account,omitempty"`
	// ViaServiceAccount pushes the secret through the service account of
	// the account's asset (ADR-0153), when it has an active one with a
	// stored secret; otherwise, and for the service account itself, the
	// account rotates by itself. Not with Via.
	ViaServiceAccount bool `json:"via_service_account,omitempty"`
}

func (h *Handler) createRotation(w http.ResponseWriter, r *http.Request, c call) {
	var in RotationCreate
	if !decode(w, r, &in) {
		return
	}
	if h.frozen(w, r) {
		return
	}
	if in.Account == uuid.Nil || in.User == uuid.Nil || in.Reference == "" || len(in.Reference) > 128 ||
		strings.ContainsFunc(in.Reference, unicode.IsControl) ||
		(in.Length != 0 && (in.Length < inventory.MinPasswordLength || in.Length > inventory.MaxPasswordLength)) ||
		(in.Create && in.Via == uuid.Nil) || in.Via == in.Account || (in.ViaServiceAccount && in.Via != uuid.Nil) {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Rotations == nil || h.Authz == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	ctx := r.Context()
	// A rotation changes a target: only while the license entitles it.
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
	// The user it runs as must still be allowed to change secrets.
	perms, err := h.Authz.Permissions(ctx, c.org, user)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !perms.Has(authz.SecretsWrite) {
		fail(w, http.StatusForbidden, "USER_NOT_ALLOWED")
		return
	}
	if in.ViaServiceAccount {
		via, err := serviceAccountOf(ctx, h.DB, c.org, in.Account)
		if err != nil {
			h.internal(w, r, err)
			return
		}
		in.Via = via
	}
	rot, err := h.Rotations.BeginModuleRotation(ctx, c.org, in.Account, user, inventory.RotationOptions{Length: in.Length,
		Via: in.Via, Create: in.Create, Module: c.module, Reference: in.Reference})
	var denied *connect.DeniedError
	switch {
	case errors.As(err, &denied):
		write(w, http.StatusForbidden, struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		}{"ACCESS_DENIED", denied.Reason})
	case errors.Is(err, connect.ErrTargetNotFound), errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case errors.Is(err, inventory.ErrRotationOpen):
		fail(w, http.StatusConflict, "ROTATION_IN_PROGRESS")
	case errors.Is(err, inventory.ErrNotRotatable):
		fail(w, http.StatusConflict, "NOT_ROTATABLE")
	case errors.Is(err, inventory.ErrPushVia):
		fail(w, http.StatusConflict, "PUSH_VIA_INVALID")
	case errors.Is(err, connect.ErrRotationsUnavailable), errors.Is(err, inventory.ErrVaultUnavailable):
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusCreated, toRotation(rot))
	}
}

func (h *Handler) getRotation(w http.ResponseWriter, r *http.Request, c call) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Rotations == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	rot, err := h.Rotations.ModuleRotation(r.Context(), c.org, id, c.module)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case errors.Is(err, connect.ErrRotationsUnavailable):
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusOK, toRotation(rot))
	}
}

// AssetImport is the body of POST assets: create the asset of an item of
// the module's source, or update the one imported from it before, as a
// member who must hold assets:write. An update follows the source for the
// name, address and description only.
type AssetImport struct {
	User        uuid.UUID       `json:"user_id"`
	ExternalKey string          `json:"external_key"`
	Name        string          `json:"name"`
	Address     string          `json:"address"`
	Platform    string          `json:"platform"`
	Node        uuid.UUID       `json:"node_id"`
	Zone        uuid.UUID       `json:"zone_id"`
	Description string          `json:"description"`
	Protocols   []AssetProtocol `json:"protocols"`
	Tags        []string        `json:"tags"`
}

// AssetProtocol is a protocol of an imported asset; no protocols selects
// the platform's defaults.
type AssetProtocol struct {
	Name string `json:"name"`
	Port int    `json:"port"`
}

// ImportedAsset is an imported asset as the module sees it.
type ImportedAsset struct {
	ExternalKey string    `json:"external_key"`
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	Created     bool      `json:"created,omitempty"`
}

func (h *Handler) importAsset(w http.ResponseWriter, r *http.Request, c call) {
	var in AssetImport
	if !decode(w, r, &in) {
		return
	}
	if h.frozen(w, r) {
		return
	}
	if in.User == uuid.Nil || in.ExternalKey == "" || len(in.Protocols) > 20 || len(in.Tags) > 50 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Inventory == nil || h.Authz == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	ctx := r.Context()
	// An import changes the inventory: only while the license entitles it.
	ok, err := h.License.Entitled(ctx, c.module)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, "MODULE_NOT_ENTITLED")
		return
	}
	// The member it runs as must still be allowed to change assets; a
	// user who is gone is not allowed either.
	user, err := iam.New(h.DB).GetUser(ctx, in.User)
	if errors.Is(err, iam.ErrNotFound) {
		fail(w, http.StatusForbidden, "USER_NOT_ALLOWED")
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
	if !perms.Has(authz.AssetsWrite) {
		fail(w, http.StatusForbidden, "USER_NOT_ALLOWED")
		return
	}
	create := inventory.AssetCreate{Name: in.Name, Address: in.Address, Platform: in.Platform, NodeID: in.Node, ZoneID: in.Zone,
		Description: in.Description, Tags: in.Tags}
	for _, p := range in.Protocols {
		create.Protocols = append(create.Protocols, inventory.Protocol{Name: p.Name, Port: p.Port})
	}
	// The member is the actor; the event names the module and the item.
	ctx = audit.WithActor(ctx, audit.UserActor(user.ID, user.Username))
	a, created, err := h.Inventory.ImportAsset(ctx, c.org, c.module, in.ExternalKey, create)
	switch {
	case errors.Is(err, inventory.ErrAssetLimit):
		fail(w, http.StatusForbidden, "ASSET_LIMIT_REACHED")
	case errors.Is(err, iam.ErrInvalid):
		fail(w, http.StatusBadRequest, "INVALID_ASSET")
	case errors.Is(err, iam.ErrConflict):
		fail(w, http.StatusConflict, "NAME_TAKEN")
	case errors.Is(err, iam.ErrNotFound):
		// The node or the zone named is not in the organization.
		fail(w, http.StatusNotFound, "NOT_FOUND")
	case err != nil:
		h.internal(w, r, err)
	default:
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		write(w, status, ImportedAsset{ExternalKey: in.ExternalKey, ID: a.ID, Name: a.Name, Status: a.Status, Created: created})
	}
}

// AssetLookup is the body of POST assets/lookup: the keys of items whose
// imported assets the module wants to know.
type AssetLookup struct {
	ExternalKeys []string `json:"external_keys"`
}

// AssetLookupResult lists the assets imported from the items asked for
// that still exist.
type AssetLookupResult struct {
	Items []ImportedAsset `json:"items"`
}

func (h *Handler) lookupAssets(w http.ResponseWriter, r *http.Request, c call) {
	var in AssetLookup
	if !decode(w, r, &in) {
		return
	}
	if h.Inventory == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	links, err := h.Inventory.ModuleAssets(r.Context(), c.org, c.module, in.ExternalKeys)
	switch {
	case errors.Is(err, iam.ErrInvalid):
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
	case err != nil:
		h.internal(w, r, err)
	default:
		out := AssetLookupResult{Items: []ImportedAsset{}}
		for _, l := range links {
			out.Items = append(out.Items, ImportedAsset{ExternalKey: l.Key, ID: l.AssetID, Name: l.Name, Status: l.Status})
		}
		write(w, http.StatusOK, out)
	}
}

// serviceAccountOf returns the active service account, with a stored
// secret or an SSH certificate, of the asset of account (ADR-0153); uuid.Nil when there is none,
// when account is it, when account is not in org, or when its asset is not
// one a secret is pushed to (a database: its own gateway rotates it).
func serviceAccountOf(ctx context.Context, db *store.DB, org, account uuid.UUID) (uuid.UUID, error) {
	var via uuid.UUID
	var platform string
	err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT s.id, a.platform FROM accounts ac
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN accounts s ON s.org_id = ac.org_id AND s.asset_id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2 AND s.id <> ac.id AND s.service_account AND s.status = 'active'
			  AND (s.secret_ref IS NOT NULL OR s.credential_type = 'certificate')`,
			org, account).Scan(&via, &platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if m := inventory.RotationMethod(platform); err != nil || (m != inventory.RotationPasswd && m != inventory.RotationWindows) {
		return uuid.Nil, err
	}
	return via, nil
}
