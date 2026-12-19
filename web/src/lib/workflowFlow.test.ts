// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { addBranch, connect, flowOfStages, insert, layout, links, problems, remove, removeBranch, type Flow } from './workflowFlow';

const two = (): Flow =>
  flowOfStages(
    [
      { name: 'Lead', required: 1, approvers: { users: ['u-1'] } },
      { name: 'Security', required: 1, approvers: { groups: ['g-1'] } },
    ],
    'Granted',
  );

describe('workflow flow', () => {
  it('turns stages into a chain that ends in a grant', () => {
    const f = two();
    expect(f.start).toBe('approval-1');
    expect(f.nodes.map((n) => [n.id, n.next])).toEqual([
      ['approval-1', 'approval-2'],
      ['approval-2', 'grant'],
      ['grant', undefined],
    ]);
  });

  it('inserts on a link and removes, keeping the chain whole', () => {
    const f = two();
    const at = links(f, 'otherwise').find((l) => l.to === 'approval-2');
    if (!at) throw new Error('no link');
    const { flow, id } = insert(f, at, 'notify', 'Copy', 'Branch 1');
    expect(flow.nodes.find((n) => n.id === 'approval-1')?.next).toBe(id);
    expect(flow.nodes.find((n) => n.id === id)?.next).toBe('approval-2');
    expect(remove(flow, id)).toEqual(f);
    // An end cannot be removed.
    expect(remove(f, 'grant')).toBe(f);
  });

  it('drops what a removed branch alone reached', () => {
    const f = two();
    const at = links(f, 'otherwise')[0];
    if (!at) throw new Error('no link');
    const c = insert(f, at, 'condition', 'Risk', 'Weekend');
    const withEnd = addBranch(c.flow, c.id, 'Night', 'deny', 'Refused');
    expect(withEnd.nodes.some((n) => n.kind === 'deny')).toBe(true);
    const back = removeBranch(withEnd, c.id, 1);
    expect(back.nodes.some((n) => n.kind === 'deny')).toBe(false);
    // Removing the condition leads its parents to its otherwise.
    expect(remove(back, c.id)).toEqual(f);
  });

  it('refuses a link that makes a loop', () => {
    const f = two();
    expect(connect(f, { node: 'approval-2' }, 'approval-1')).toBeUndefined();
    const skip = connect(f, { node: 'approval-1' }, 'grant');
    expect(skip?.nodes.map((n) => n.id)).toEqual(['approval-1', 'grant']);
  });

  it('says what a node misses', () => {
    expect(problems({ id: 'a', kind: 'approval', name: 'A', required: 2, approvers: { users: ['u-1'] } })).toEqual(['wfd.p.required']);
    expect(problems({ id: 'd', kind: 'deny', name: 'No' })).toEqual(['wfd.p.message']);
    expect(problems({ id: 'c', kind: 'condition', name: 'C', branches: [{ name: 'b', rules: [], next: 'x' }], otherwise: 'x' })).toEqual(['wfd.p.rules']);
  });

  it('lays out top-down, every link going down', () => {
    const f = two();
    const at = links(f, 'otherwise')[0];
    if (!at) throw new Error('no link');
    const c = insert(f, at, 'condition', 'Risk', 'Weekend');
    const flow = addBranch(c.flow, c.id, 'Night', 'deny', 'Refused');
    const { places, cols } = layout(flow);
    for (const l of links(flow, 'otherwise')) {
      if ('start' in l.from) continue;
      expect(places.get(l.to)?.row).toBeGreaterThan(places.get(l.from.node)?.row ?? 0);
    }
    expect(cols).toBe(2);
  });
});
