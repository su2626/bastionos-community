// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { closed, EQUAL, hidden, neighbour, place, put, readSaved, relayout, share, show, single, splitKey, tracks, type Split } from './split';

const tabs = ['a', 'b', 'c', 'd', 'e'];

describe('split panes', () => {
  it('fills new panes with the tabs not shown, and keeps the focused one when shrinking', () => {
    let s = relayout(single('b'), 'cols', tabs);
    expect(s).toEqual({ layout: 'cols', panes: ['b', 'a'], focus: 0 });
    s = relayout(s, 'grid', tabs);
    expect(s.panes).toEqual(['b', 'a', 'c', 'd']);
    expect(hidden(s, tabs)).toEqual(['e']);
    // Side by side to stacked: the same panes.
    expect(relayout(relayout(single('b'), 'cols', tabs), 'rows', tabs).panes).toEqual(['b', 'a']);
    // Back to one: the pane with the keys stays.
    s = relayout({ ...s, focus: 2 }, 'one', tabs);
    expect(s).toEqual({ layout: 'one', panes: ['c'], focus: 0 });
    // Four to two: the focused pane and the first other.
    expect(relayout({ layout: 'grid', panes: ['a', 'b', 'c', 'd'], focus: 3 }, 'cols', tabs)).toEqual({ layout: 'cols', panes: ['a', 'd'], focus: 1 });
    // Fewer tabs than panes: the rest is free.
    expect(relayout(single('a'), 'grid', ['a']).panes).toEqual(['a', '', '', '']);
  });

  it('places a new session in the free pane first', () => {
    let s: Split = { layout: 'grid', panes: ['a', '', '', ''], focus: 0 };
    s = place(s, 'b');
    expect(s).toEqual({ layout: 'grid', panes: ['a', 'b', '', ''], focus: 1 });
    s = place(place(s, 'c'), 'd');
    expect(s.panes).toEqual(['a', 'b', 'c', 'd']);
    // All full: the pane with the keys.
    expect(place(s, 'e').panes).toEqual(['a', 'b', 'c', 'e']);
    // Shown already: its pane takes the keys.
    expect(place(s, 'a').focus).toBe(0);
    // On one pane, as before: the new tab in front.
    expect(place(single('a'), 'b')).toEqual(single('b'));
  });

  it('shows a tab, moves it by drag and drop, swaps two', () => {
    const s: Split = { layout: 'cols', panes: ['a', 'b'], focus: 0 };
    expect(show(s, 'b').focus).toBe(1);
    expect(show(s, 'c').panes).toEqual(['c', 'b']);
    expect(show(s, '').panes).toEqual(['', 'b']);
    expect(put(s, 'c', 1)).toEqual({ layout: 'cols', panes: ['a', 'c'], focus: 1 });
    expect(put(s, 'a', 1)).toEqual({ layout: 'cols', panes: ['b', 'a'], focus: 1 });
  });

  it('shows the next hidden tab where one closed', () => {
    expect(closed(single('b'), 'b', ['a', 'b', 'c'])).toEqual(single('c'));
    expect(closed(single('c'), 'c', ['a', 'b', 'c'])).toEqual(single('b'));
    expect(closed(single('a'), 'a', ['a'])).toEqual(single(''));
    const s: Split = { layout: 'cols', panes: ['a', 'b'], focus: 0 };
    // b is shown already: a's pane takes c, not b.
    expect(closed(s, 'a', ['a', 'b', 'c']).panes).toEqual(['c', 'b']);
    expect(closed(s, 'a', ['a', 'b']).panes).toEqual(['', 'b']);
    // A tab not shown leaves the panes alone.
    expect(closed(s, 'c', ['a', 'b', 'c'])).toBe(s);
  });

  it('moves between panes and stops at the edges', () => {
    const grid = (focus: number): Split => ({ layout: 'grid', panes: ['a', 'b', 'c', 'd'], focus });
    expect(neighbour(grid(0), 'right')).toBe(1);
    expect(neighbour(grid(0), 'down')).toBe(2);
    expect(neighbour(grid(3), 'left')).toBe(2);
    expect(neighbour(grid(3), 'up')).toBe(1);
    expect(neighbour(grid(1), 'right')).toBe(1);
    expect(neighbour(grid(2), 'down')).toBe(2);
    expect(neighbour({ layout: 'rows', panes: ['a', 'b'], focus: 0 }, 'down')).toBe(1);
    expect(neighbour({ layout: 'rows', panes: ['a', 'b'], focus: 0 }, 'right')).toBe(0);
    expect(neighbour({ layout: 'cols', panes: ['a', 'b'], focus: 1 }, 'left')).toBe(0);
  });

  it('reads its keys on Ctrl+Shift only, by physical key', () => {
    const k = (key: string, code: string, mods: Partial<KeyboardEvent> = {}) =>
      splitKey({ key, code, ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, ...mods });
    // AZERTY: Shift+& is 1.
    expect(k('1', 'Digit1')).toEqual({ kind: 'layout', layout: 'one' });
    expect(k('"', 'Digit3')).toEqual({ kind: 'layout', layout: 'rows' });
    expect(k("'", 'Digit4')).toEqual({ kind: 'layout', layout: 'grid' });
    expect(k('5', 'Digit5')).toBeNull();
    expect(k('ArrowLeft', 'ArrowLeft')).toEqual({ kind: 'move', dir: 'left' });
    expect(k('Enter', 'Enter')).toEqual({ kind: 'zoom' });
    // Without Shift, or with Alt (AltGr), the keys stay the shell's.
    expect(k('ArrowLeft', 'ArrowLeft', { shiftKey: false })).toBeNull();
    expect(k('2', 'Digit2', { altKey: true })).toBeNull();
  });
});

describe('pane sizes', () => {
  it('keeps every pane at least 15 % wide', () => {
    expect(share(0.02)).toBe(0.15);
    expect(share(0.99)).toBe(0.85);
    expect(share(0.4567)).toBe(0.457);
    expect(share(Number.NaN)).toBe(0.5);
  });

  it('gives the grid tracks of each layout', () => {
    expect(tracks('one', { col: 0.3, row: 0.7 })).toEqual({});
    expect(tracks('cols', { col: 0.3, row: 0.7 })).toEqual({ gridTemplateColumns: 'minmax(0, 0.3fr) minmax(0, 0.7fr)' });
    expect(tracks('rows', { col: 0.3, row: 0.7 })).toEqual({ gridTemplateRows: 'minmax(0, 0.7fr) minmax(0, 0.3fr)' });
    expect(Object.keys(tracks('grid', EQUAL))).toEqual(['gridTemplateColumns', 'gridTemplateRows']);
  });

  it('reads a remembered split back, and falls back on anything broken', () => {
    expect(readSaved({ layout: 'grid', sizes: { col: 0.4, row: 0.6 } })).toEqual({ layout: 'grid', sizes: { col: 0.4, row: 0.6 } });
    expect(readSaved({ layout: 'five', sizes: { col: 'x', row: 9 } })).toEqual({ layout: 'one', sizes: { col: 0.5, row: 0.85 } });
    expect(readSaved(null)).toEqual({ layout: 'one', sizes: EQUAL });
  });
});
