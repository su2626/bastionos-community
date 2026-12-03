// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo } from 'react';
import { nodePaths, useNodes } from './inventory';
import { useAccountsById, useAllAssets, useGroups, useMembers } from './policies';

export interface Option {
  id: string;
  label: string;
}

/** Labels of everything a policy can name, by id; ids not (or not yet) known show shortened. */
export function useLabels(org: string, accountIds: readonly string[], canMembers: boolean, canGroups: boolean) {
  const members = useMembers(org, canMembers);
  const groups = useGroups(org, canGroups);
  const nodes = useNodes(org);
  const assets = useAllAssets(org);
  const accounts = useAccountsById(org, accountIds);
  return useMemo(() => {
    const assetName = new Map((assets.data?.items ?? []).map((a) => [a.id, a.name]));
    const users: Option[] = (members.data?.items ?? []).map((u) => ({
      id: u.id,
      label: u.display_name && u.display_name !== u.username ? `${u.username} (${u.display_name})` : u.username,
    }));
    const grp: Option[] = (groups.data?.items ?? []).map((g) => ({ id: g.id, label: g.name }));
    const paths = nodePaths(nodes.data?.items ?? []);
    const nds: Option[] = [...paths].map(([id, label]) => ({ id, label })).sort((a, b) => a.label.localeCompare(b.label));
    const ast: Option[] = (assets.data?.items ?? []).map((a) => ({ id: a.id, label: a.name }));
    const acc = new Map<string, string>();
    for (const q of accounts) {
      if (q.data) acc.set(q.data.id, `${q.data.username}@${assetName.get(q.data.asset_id) ?? q.data.asset_id.slice(0, 8)}`);
    }
    const all = new Map<string, string>();
    for (const o of [...users, ...grp, ...nds, ...ast]) all.set(o.id, o.label);
    for (const [id, l] of acc) all.set(id, l);
    const label = (id: string) => all.get(id) ?? `${id.slice(0, 8)}…`;
    return { users, groups: grp, nodes: nds, assets: ast, label };
  }, [members.data, groups.data, nodes.data, assets.data, accounts]);
}

