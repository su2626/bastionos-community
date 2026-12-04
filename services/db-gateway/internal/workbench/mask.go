// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/datamask"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// masker masks the results of a session with its grant's masking
// policies (ADR-0108). A nil masker masks nothing.
type masker struct {
	set     *datamask.Set
	kind    cmdpolicy.Kind
	dialect dbcore.Dialect
}

// kinds are how the masker reads the SQL of each protocol.
var kinds = map[string]cmdpolicy.Kind{PostgreSQL: cmdpolicy.PostgreSQL, MySQL: cmdpolicy.MySQL,
	SQLServer: cmdpolicy.SQLServer, Oracle: cmdpolicy.Oracle}

// redactions are how a refused statement of each protocol is redacted in
// its record.
var redactions = map[string]dbcore.Dialect{PostgreSQL: dbcore.PostgreSQL, MySQL: dbcore.MySQL,
	SQLServer: dbcore.SQLServer, Oracle: dbcore.Oracle}

// newMasker is the masker of a session of protocol with grant g; nil
// when no policy applies. Policies that do not compile end the session.
func newMasker(g *dbcore.Grant, protocol string) (*masker, error) {
	if g == nil || len(g.MaskingPolicies) == 0 {
		return nil, nil
	}
	set, err := datamask.Compile(g.MaskingPolicies)
	if err != nil {
		return nil, err
	}
	return &masker{set: set, kind: kinds[protocol], dialect: redactions[protocol]}, nil
}

// refused returns the policy that refuses sql, nil when it may run.
func (m *masker) refused(sql string) *datamask.Rule {
	if m == nil {
		return nil
	}
	return m.set.Refused(sql, m.kind)
}

// plan is how the columns of a result of query are masked; nil when none
// is. query is "" for an export of named columns.
func (m *masker) plan(query string, columns []string) []*datamask.Rule {
	if m == nil {
		return nil
	}
	p := m.set.Plan(query, m.kind, columns)
	for _, r := range p {
		if r != nil {
			return p
		}
	}
	return nil
}

// maskValues masks vals (nil, string or []byte, as a stream hands them)
// in place by plan.
func maskValues(plan []*datamask.Rule, vals []any) {
	for i, r := range plan {
		if r == nil || i >= len(vals) {
			continue
		}
		switch x := vals[i].(type) {
		case string:
			vals[i] = r.Mask(x)
		case []byte:
			vals[i] = r.Mask(text(x))
		}
	}
}

// masked lists the columns plan masks.
func masked(plan []*datamask.Rule) []int {
	var out []int
	for i, r := range plan {
		if r != nil {
			out = append(out, i)
		}
	}
	return out
}

// refusalMessage tells the user why a statement did not run.
func refusalMessage(r *datamask.Rule) string {
	return "BastionOS refused this statement: the masking policy \"" + r.Name +
		"\" applies to this account, and the statement could pass masked values on elsewhere than in its results, runs SQL the gateway cannot read, or reads a whole row as one value (row_to_json(t), SELECT t FROM t, FOR JSON…) or renames columns by position (FROM t AS s(a, b)): name the columns instead of renaming them by position. Statements that keep values in a variable (@x := …, INTO @x, set_config) or copy unnamed columns (INSERT … SELECT *) are refused as well."
}

// refusal is the record of sql, which masking policy r refused before it
// reached the server: a statement a policy denied, naming r, as the
// records of command policies do (ADR-0034), so that the attempt shows
// in the connection's statements and the audit trail.
func (m *masker) refusal(sql string, r *datamask.Rule) dbcore.CommandItem {
	item := dbcore.Statement(sql, m.dialect)
	item.Policy = &dbcore.PolicyRef{ID: r.ID, Name: r.Name, Version: max(r.Version, 1), Action: cmdpolicy.ActionDeny}
	return item
}
