// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package signin

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Sign-in rules are installation-wide while a group's name belongs to its
// organization: a condition on a group says which organizations it looks
// in. Rules stored before (1.6.3, 1.6.4) had the name alone; they are
// bound once to the organizations that have such a group (ADR-0160).

// MaxFilterOrgs is how many organizations a condition names.
const MaxFilterOrgs = 100

// Condition is one test of a user filter.
type Condition struct {
	access.Condition
	// Organizations are those whose groups a condition on a group looks
	// at: nil for a condition stored before they were asked for, empty
	// when none had such a group.
	Organizations []uuid.UUID `json:"organizations,omitzero"`
	// ToConfirm marks organizations BastionOS chose without being sure of
	// them, until an administrator saves the rule.
	ToConfirm bool `json:"to_confirm,omitempty"`
}

// Filter is a list of conditions that must all hold; empty is no filter.
type Filter []Condition

// GroupRef is a group a user belongs to.
type GroupRef struct {
	ID, Org uuid.UUID
	Name    string
	Active  bool
}

// normalizeFilter checks f as an administrator wrote it: a condition on a
// group names its organizations, the others none.
func normalizeFilter(f Filter) (Filter, error) {
	plain := make(access.Filter, len(f))
	for i, c := range f {
		plain[i] = c.Condition
	}
	plain, err := access.NormalizeFilter(plain, access.UserAttrs)
	if err != nil {
		return nil, ErrInvalid
	}
	out := make(Filter, len(f))
	for i, c := range f {
		out[i] = Condition{Condition: plain[i]}
		if plain[i].Attr != access.AttrGroup {
			if len(c.Organizations) > 0 {
				return nil, ErrInvalid
			}
			continue
		}
		orgs, ok := sortedIDs(c.Organizations)
		if !ok || len(orgs) == 0 || len(orgs) > MaxFilterOrgs {
			return nil, ErrInvalid
		}
		out[i].Organizations = orgs
	}
	return out, nil
}

func decodeFilter(b []byte) (Filter, error) {
	out := Filter{}
	if len(b) == 0 {
		return out, nil
	}
	return out, json.Unmarshal(b, &out)
}

func encodeFilter(f Filter) ([]byte, error) {
	if f == nil {
		f = Filter{}
	}
	return json.Marshal(f)
}

// Organizations are the organizations f names.
func (f Filter) Organizations() []uuid.UUID {
	var out []uuid.UUID
	for _, c := range f {
		for _, id := range c.Organizations {
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

// ToConfirm reports whether an administrator should check the
// organizations of f.
func (f Filter) ToConfirm() bool {
	return slices.ContainsFunc(f, func(c Condition) bool { return c.ToConfirm })
}

func (c Condition) unbound() bool { return c.Attr == access.AttrGroup && c.Organizations == nil }

// match reports whether req's user meets every condition of f, for a rule
// doing action.
func (f Filter) match(req Request, action string) bool {
	if req.Attrs == nil {
		return false
	}
	return !slices.ContainsFunc(f, func(c Condition) bool {
		have := req.Attrs[c.Attr]
		if c.Attr == access.AttrGroup {
			have = c.groups(req.Member, action)
		}
		return !c.Match(have)
	})
}

// groups are the names of the user's groups c looks at. A disabled group
// opens nothing but still restricts, like in the rest of a rule. Without
// an organization, a group of any of them counts only where it can but
// refuse the sign-in or leave it to the next rules.
func (c Condition) groups(member []GroupRef, action string) []string {
	narrows := (action == ActionDeny) != (c.Op == access.OpNotEquals)
	var out []string
	for _, g := range member {
		known := slices.Contains(c.Organizations, g.Org) || (len(c.Organizations) == 0 && narrows)
		if known && (g.Active || action != ActionAllow) {
			out = append(out, g.Name)
		}
	}
	return out
}

// bindTx gives the conditions of rules stored with a group's name alone
// the organizations that have such a group now, so that a group created
// later elsewhere does not count. What the rules decide does not change;
// where more than one organization, none, or a pattern fits, the rule is
// marked for an administrator to confirm. It reports whether a rule
// changed.
func (s *Store) bindTx(ctx context.Context, tx pgx.Tx, rules []Rule) (bool, error) {
	unbound := func(r Rule) bool { return slices.ContainsFunc(r.UserFilter, Condition.unbound) }
	if !slices.ContainsFunc(rules, unbound) {
		return false, nil
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE sign_in_rules IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return false, err
	}
	rules, err := selectTx(ctx, tx, false)
	if err != nil {
		return false, err
	}
	names, err := groupsByOrgTx(ctx, tx)
	if err != nil {
		return false, err
	}
	actor := audit.Actor{Type: audit.ActorSystem, Display: "controlplane"}
	for _, r := range rules {
		if !unbound(r) {
			continue
		}
		for i := range r.UserFilter {
			if c := &r.UserFilter[i]; c.unbound() {
				c.bind(names)
			}
		}
		filter, err := encodeFilter(r.UserFilter)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, "UPDATE sign_in_rules SET user_filter = $2, version = version + 1, updated_at = $3 WHERE id = $1",
			r.ID, filter, s.now().UTC()); err != nil {
			return false, err
		}
		if err := audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: store.SystemOrgID, Actor: &actor,
			Target: map[string]string{"sign_in_rule_id": r.ID.String()}, Outcome: audit.Success,
			Data: audit.Change(resource, "bind_groups", r.ID, map[string]any{"name": r.Name,
				"organizations": r.UserFilter.Organizations(), "to_confirm": r.UserFilter.ToConfirm()})}); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (c *Condition) bind(names map[uuid.UUID][]string) {
	positive := c.Condition
	if c.Op == access.OpNotEquals {
		positive.Op = access.OpEquals
	}
	orgs := []uuid.UUID{}
	for org, groups := range names {
		if positive.Match(groups) {
			orgs = append(orgs, org)
		}
	}
	c.Organizations, _ = sortedIDs(orgs)
	c.ToConfirm = len(orgs) != 1 || positive.Op != access.OpEquals
}

// organizationsTx returns the names of the organizations, by ID.
func organizationsTx(ctx context.Context, tx pgx.Tx) (map[uuid.UUID]string, []uuid.UUID, error) {
	rows, err := tx.Query(ctx, "SELECT id, display_name FROM organizations ORDER BY id LIMIT 10000")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names := map[uuid.UUID]string{}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, nil, err
		}
		names[id] = name
		ids = append(ids, id)
	}
	return names, ids, rows.Err()
}

func groupsByOrgTx(ctx context.Context, tx pgx.Tx) (map[uuid.UUID][]string, error) {
	_, orgs, err := organizationsTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID][]string{}
	err = inEachOrg(ctx, tx, orgs, func(org uuid.UUID) error {
		rows, err := tx.Query(ctx, "SELECT name FROM groups WHERE org_id = $1", org)
		if err != nil {
			return err
		}
		out[org], err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// OrganizationNames returns the names of the organizations, by ID.
func (s *Store) OrganizationNames(ctx context.Context) (map[uuid.UUID]string, error) {
	var out map[uuid.UUID]string
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, _, err = organizationsTx(ctx, tx)
		return err
	})
	return out, mapError(err)
}

// BindGroups binds the rules stored with a group's name alone and says
// which rules an administrator should confirm. Reading the rules binds
// them too: this only does it at the start, before new groups appear.
func (s *Store) BindGroups(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	rules, err := s.List(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log(ctx, "reading the sign-in rules failed", "error", err.Error())
		}
		return
	}
	for _, r := range rules {
		if r.UserFilter.ToConfirm() {
			log(ctx, "a sign-in rule names a group without a sure organization: open it and save it to confirm",
				"rule", r.Name, "action", r.Action)
		}
	}
}
