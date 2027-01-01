// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { folderCounts, folderRows, subtree } from './tree';

const n = (id: string, name: string, parent_id?: string) => ({ id, org_id: 'o', name, created_at: '', updated_at: '', ...(parent_id ? { parent_id } : {}) });
const nodes = [n('a', 'Client1'), n('b', 'Prod', 'a'), n('c', 'web', 'b'), n('d', 'Test'), n('e', 'Recette', 'a')];
const names = (r: { name: string }[]) => r.map((x) => x.name);

describe('folder tree', () => {
  it('shows the top folders folded, by name', () => {
    expect(names(folderRows(nodes, new Set(), '', ''))).toEqual(['Client1', 'Test']);
  });

  it('shows the children of opened folders and of the selection', () => {
    expect(names(folderRows(nodes, new Set(['a']), '', ''))).toEqual(['Client1', 'Prod', 'Recette', 'Test']);
    const rows = folderRows(nodes, new Set(), 'c', '');
    expect(names(rows)).toEqual(['Client1', 'Prod', 'web', 'Recette', 'Test']);
    expect(rows.find((r) => r.name === 'web')?.path).toBe('Client1/Prod/web');
    expect(rows.find((r) => r.name === 'Client1')?.forced).toBe(true);
  });

  it('keeps only what matches the search, under its ancestors', () => {
    const rows = folderRows(nodes, new Set(), '', 'WEB');
    expect(names(rows)).toEqual(['Client1', 'Prod', 'web']);
    expect(rows.filter((r) => r.match).map((r) => r.name)).toEqual(['web']);
  });

  it('counts the assets of a folder with those below it', () => {
    const counts = folderCounts([{ ...n('a', 'Client1'), assets: 1 }, { ...n('b', 'Prod', 'a'), assets: 2 }, { ...n('c', 'web', 'b'), assets: 4 }, n('d', 'Test')]);
    expect([...counts]).toEqual([['a', 7], ['b', 6], ['c', 4], ['d', 0]]);
  });

  it('knows what is below a folder', () => {
    expect([...subtree(nodes, 'a')].sort()).toEqual(['a', 'b', 'c', 'e']);
  });
});
