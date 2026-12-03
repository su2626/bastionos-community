// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"fmt"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Policies checks a connection's statements against its grant's command
// policies (ADR-0034).
type Policies struct {
	set *cmdpolicy.Set
	d   Dialect
}

// NewPolicies compiles g's command policies for statements in dialect d.
// A grant whose policies do not compile refuses the connection.
func NewPolicies(g Grant, d Dialect) (*Policies, error) {
	set, err := cmdpolicy.Compile(g.CommandPolicies)
	if err != nil {
		return nil, err
	}
	return &Policies{set: set, d: d}, nil
}

// Denies reports whether a policy of the connection refuses statements.
func (p *Policies) Denies() bool { return p != nil && p.set.Denies() }

func (p *Policies) kind() cmdpolicy.Kind {
	switch p.d {
	case MySQL:
		return cmdpolicy.MySQL
	case Redis:
		return cmdpolicy.Redis
	case MongoDB:
		return cmdpolicy.MongoDB
	case SQLServer:
		return cmdpolicy.SQLServer
	case Kubernetes:
		return cmdpolicy.Kubernetes
	case Oracle:
		return cmdpolicy.Oracle
	}
	return cmdpolicy.PostgreSQL
}

// Verdict returns the policy that matched command text q, if any, and
// names it in item, the record of q.
func (p *Policies) Verdict(q string, item *CommandItem) *cmdpolicy.Verdict {
	if p == nil || p.set.Empty() {
		return nil
	}
	v := p.set.Check(q, p.kind())
	if v != nil {
		item.Policy = &PolicyRef{ID: v.Rule.ID, Name: v.Rule.Name, Version: v.Rule.Version, Action: v.Rule.Action}
	}
	return v
}

// Check returns the record of statement text q and the policy that
// matched it, if any. The whole text is checked; the record is clipped
// and redacted.
func (p *Policies) Check(q string) (CommandItem, *cmdpolicy.Verdict) {
	var d Dialect
	if p != nil {
		d = p.d
	}
	item := Statement(q, d)
	if p == nil || p.set.Empty() {
		return item, nil
	}
	v := p.set.Check(q, p.kind())
	if v != nil {
		item.Policy = &PolicyRef{ID: v.Rule.ID, Name: v.Rule.Name, Version: v.Rule.Version, Action: v.Rule.Action}
	}
	return item, v
}

// Refusal is what a client is told of a statement policy refused.
func Refusal(policy string) string {
	return fmt.Sprintf("command refused by the BastionOS policy %q", policy)
}
