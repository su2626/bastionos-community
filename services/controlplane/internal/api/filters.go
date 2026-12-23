// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
)

// fromAPIFilter is an attribute filter as written (ADR-0160); the
// repositories check it.
func fromAPIFilter(f *apigen.AttributeFilter) access.Filter {
	if f == nil {
		return nil
	}
	out := make(access.Filter, 0, len(*f))
	for _, c := range *f {
		out = append(out, access.Condition{Attr: string(c.Attr), Op: string(c.Op), Values: c.Values})
	}
	return out
}

func toAPIFilter(f access.Filter) apigen.AttributeFilter {
	out := make(apigen.AttributeFilter, 0, len(f))
	for _, c := range f {
		out = append(out, apigen.AttributeCondition{
			Attr: apigen.AttributeConditionAttr(c.Attr), Op: apigen.AttributeConditionOp(c.Op), Values: c.Values})
	}
	return out
}

// names is a list never nil, for the API's required arrays.
func names(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
