// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Node } from './inventory';

/** One visible line of the folder tree. */
export interface FolderRow {
  id: string;
  name: string;
  path: string;
  depth: number;
  hasChildren: boolean;
  open: boolean;
  /** Kept open by the selection or the search, whatever the user folded. */
  forced: boolean;
  /** The folder's name matches the search. */
  match: boolean;
}

/**
 * The lines of the folder tree, depth first and by name. Without a search,
 * the top folders show, and the children of those the user opened and of
 * the selected folder's ancestors. With one, only the folders whose name
 * contains it show, under their ancestors.
 */
type TreeNode = Pick<Node, 'id' | 'name' | 'parent_id'>;

export function folderRows(nodes: readonly TreeNode[], open: ReadonlySet<string>, selected: string, q: string): FolderRow[] {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const children = new Map<string, TreeNode[]>();
  for (const n of nodes) {
    const parent = n.parent_id && byId.has(n.parent_id) ? n.parent_id : '';
    const list = children.get(parent) ?? [];
    list.push(n);
    children.set(parent, list);
  }
  for (const list of children.values()) list.sort((a, b) => a.name.localeCompare(b.name));
  const ancestors = (id: string): string[] => {
    const out: string[] = [];
    let n = byId.get(id);
    for (let i = 0; n?.parent_id && i < 64; i++) {
      out.push(n.parent_id);
      n = byId.get(n.parent_id);
    }
    return out;
  };
  const forced = new Set(selected ? ancestors(selected) : []);
  const s = q.trim().toLowerCase();
  const matches = new Set<string>();
  let visible: Set<string> | undefined;
  if (s !== '') {
    visible = new Set();
    for (const n of nodes) {
      if (!n.name.toLowerCase().includes(s)) continue;
      matches.add(n.id);
      visible.add(n.id);
      for (const a of ancestors(n.id)) {
        visible.add(a);
        forced.add(a);
      }
    }
  }
  const rows: FolderRow[] = [];
  const seen = new Set<string>();
  const walk = (parent: string, depth: number, prefix: string) => {
    for (const n of children.get(parent) ?? []) {
      if (seen.has(n.id) || (visible && !visible.has(n.id))) continue;
      seen.add(n.id);
      const kids = (children.get(n.id) ?? []).filter((c) => !visible || visible.has(c.id));
      const isForced = forced.has(n.id);
      const isOpen = kids.length > 0 && (isForced || open.has(n.id));
      const path = prefix ? `${prefix}/${n.name}` : n.name;
      rows.push({ id: n.id, name: n.name, path, depth, hasChildren: kids.length > 0, open: isOpen, forced: isForced, match: matches.has(n.id) });
      if (isOpen && depth < 64) walk(n.id, depth + 1, path);
    }
  };
  walk('', 0, '');
  return rows;
}
