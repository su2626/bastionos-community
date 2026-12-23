// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Schemas } from './http';
import type { Key } from './messages';

/*
 * Attribute filters (ADR-0160): conditions that must all hold, each an
 * attribute, an operator and values (any of them).
 */

export type AttributeFilter = Schemas['AttributeFilter'];
export type AttributeCondition = Schemas['AttributeCondition'];
export type Attr = AttributeCondition['attr'];
export type Op = AttributeCondition['op'];

export const USER_ATTRS: readonly Attr[] = ['group', 'username', 'display_name', 'email'];
export const ASSET_ATTRS: readonly Attr[] = ['name', 'address', 'platform', 'tag', 'node', 'account'];
export const OPS: readonly Op[] = ['equals', 'not_equals', 'contains', 'starts_with', 'ends_with', 'regex', 'in_network'];
export const MAX_CONDITIONS = 10;

/** The values typed in a field, comma separated. */
export function splitValues(s: string): string[] {
  return [...new Set(s.split(',').map((x) => x.trim()).filter(Boolean))];
}

/** Whether every condition has values: what the API accepts. */
export function filterComplete(f: AttributeFilter): boolean {
  return f.every((c) => c.values.length > 0);
}

/** A filter in one line, for the lists. */
export function filterSummary(f: AttributeFilter, t: (k: Key) => string): string {
  return f.map((c) => `${t(`filter.attr.${c.attr}` as Key)} ${t(`filter.op.${c.op}` as Key)} ${c.values.join(', ')}`).join(' · ');
}
