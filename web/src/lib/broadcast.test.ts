// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { castSplit, groupOf, roleOf, start, toggle, without } from './broadcast';

describe('broadcast', () => {
  it('keeps at most three targets, never the source', () => {
    const c = start('a', ['a', 'b', 'c', 'b', 'd', 'e'], 'g');
    expect(c).toEqual({ group: 'g', source: 'a', targets: ['b', 'c', 'd'] });
    expect(start('a', [], 'g')).toBeNull();
    expect(start('a', ['a'], 'g')).toBeNull();
  });

  it('gives the group to its members only', () => {
    const c = start('a', ['b'], 'g');
    expect(groupOf(c, 'a')).toBe('g');
    expect(groupOf(c, 'b')).toBe('g');
    expect(groupOf(c, 'c')).toBe('');
    expect(groupOf(null, 'a')).toBe('');
    expect(roleOf(c, 'a')).toBe('source');
    expect(roleOf(c, 'b')).toBe('target');
    expect(roleOf(c, 'c')).toBe('');
  });

  it('ends with its source or its last target', () => {
    const c = start('a', ['b', 'c'], 'g');
    expect(without(c, 'a')).toBeNull();
    expect(without(c, 'b')).toEqual({ group: 'g', source: 'a', targets: ['c'] });
    expect(without(without(c, 'b'), 'c')).toBeNull();
    expect(without(c, 'z')).toBe(c);
  });

  it('refuses a fourth target', () => {
    expect(toggle(['b', 'c', 'd'], 'e')).toEqual(['b', 'c', 'd']);
    expect(toggle(['b', 'c', 'd'], 'c')).toEqual(['b', 'd']);
    expect(toggle(['b'], 'c')).toEqual(['b', 'c']);
  });

  it('shows the whole broadcast, the source with the keys', () => {
    expect(castSplit({ group: 'g', source: 'a', targets: ['b'] })).toEqual({ layout: 'cols', panes: ['a', 'b'], focus: 0 });
    expect(castSplit({ group: 'g', source: 'a', targets: ['b', 'c'] })).toEqual({ layout: 'grid', panes: ['a', 'b', 'c', ''], focus: 0 });
  });
});
