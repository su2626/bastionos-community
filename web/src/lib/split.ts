// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Split terminal space: up to four sessions side by side. The tabs stay
// the list of open sessions; a layout cuts the middle of the space into
// panes, and each pane shows one tab, or nothing. Every tab keeps its own
// connection whether shown or not: these functions only say which tab is
// shown where.

/** One pane; two side by side; two one above the other; a grid of four. */
export type Layout = 'one' | 'cols' | 'rows' | 'grid';

export const LAYOUTS: readonly Layout[] = ['one', 'cols', 'rows', 'grid'];

export const SLOTS: Record<Layout, number> = { one: 1, cols: 2, rows: 2, grid: 4 };

/** Which tab each pane shows ('' for none), and the pane with the keys. */
export interface Split {
  layout: Layout;
  panes: string[];
  focus: number;
}

export const single = (key = ''): Split => ({ layout: 'one', panes: [key], focus: 0 });

/** The tab of the pane with the keys, or ''. */
export const focused = (s: Split): string => s.panes[s.focus] ?? '';

/** Tabs open and not shown, in the order of the tabs. */
export const hidden = (s: Split, tabs: readonly string[]): string[] => tabs.filter((k) => !s.panes.includes(k));

/**
 * Another layout. Growing fills the new panes with the tabs not shown;
 * shrinking keeps the pane with the keys first, then the others in order.
 */
export function relayout(s: Split, layout: Layout, tabs: readonly string[]): Split {
  const n = SLOTS[layout];
  let panes: string[];
  let focus = s.focus;
  if (n >= s.panes.length) {
    const spare = hidden(s, tabs);
    panes = [...s.panes];
    while (panes.length < n) panes.push(spare.shift() ?? '');
  } else {
    const order = [s.focus, ...s.panes.map((_, i) => i).filter((i) => i !== s.focus)];
    const kept = order.slice(0, n).sort((a, b) => a - b);
    panes = kept.map((i) => s.panes[i] ?? '');
    focus = kept.indexOf(s.focus);
  }
  return { layout, panes, focus: Math.max(0, Math.min(focus, n - 1)) };
}

/** A tab brought forward: its pane takes the keys, else the pane with the keys shows it. */
export function show(s: Split, key: string): Split {
  const at = s.panes.indexOf(key);
  if (key && at >= 0) return { ...s, focus: at };
  const panes = [...s.panes];
  panes[s.focus] = key;
  return { ...s, panes };
}

/**
 * A session just opened: in the pane with the keys if it is empty, else
 * in the first empty pane, else in the pane with the keys.
 */
export function place(s: Split, key: string): Split {
  const at = s.panes.indexOf(key);
  if (at >= 0) return { ...s, focus: at };
  if (focused(s) === '') return show(s, key);
  const empty = s.panes.indexOf('');
  if (empty >= 0) return show({ ...s, focus: empty }, key);
  return show(s, key);
}

/** A tab put in a given pane, as by drag and drop; a pane showing it already gives it up. */
export function put(s: Split, key: string, pane: number): Split {
  const panes = s.panes.map((k) => (k === key ? '' : k));
  const was = s.panes.indexOf(key);
  // Dropped where another tab was: they swap.
  if (was >= 0) panes[was] = s.panes[pane] ?? '';
  panes[pane] = key;
  return { ...s, panes, focus: pane };
}

/**
 * A tab closed: its pane shows the next tab not shown, or nothing. On a
 * single pane this is the tab at the same place, as before the split.
 */
export function closed(s: Split, key: string, before: readonly string[]): Split {
  const at = s.panes.indexOf(key);
  if (at < 0) return s;
  const rest = before.filter((k) => k !== key);
  const free = rest.filter((k) => !s.panes.includes(k));
  const i = before.indexOf(key);
  // The tab now at the same place, or the one before it, if not shown.
  const near = rest[Math.min(i, rest.length - 1)];
  const next = near !== undefined && free.includes(near) ? near : (free[0] ?? '');
  const panes = [...s.panes];
  panes[at] = next;
  return { ...s, panes };
}

export type Direction = 'left' | 'right' | 'up' | 'down';

/** The pane next to the one with the keys, or the same one at an edge. */
export function neighbour(s: Split, dir: Direction): number {
  const cols = s.layout === 'cols' || s.layout === 'grid' ? 2 : 1;
  const n = s.panes.length;
  const row = Math.floor(s.focus / cols);
  const col = s.focus % cols;
  const to =
    dir === 'left' ? (col > 0 ? s.focus - 1 : s.focus)
    : dir === 'right' ? (col < cols - 1 ? s.focus + 1 : s.focus)
    : dir === 'up' ? (row > 0 ? s.focus - cols : s.focus)
    : s.focus + cols < n ? s.focus + cols : s.focus;
  return to;
}

/**
 * The split keys, read on Ctrl+Shift so that the shell keeps everything
 * else: 1 to 4 for the layouts, the arrows between panes, Enter to zoom
 * the pane with the keys. By physical key, so it works on AZERTY too.
 */
export type SplitKey = { kind: 'layout'; layout: Layout } | { kind: 'move'; dir: Direction } | { kind: 'zoom' };

export function splitKey(e: Pick<KeyboardEvent, 'key' | 'code' | 'ctrlKey' | 'shiftKey' | 'altKey' | 'metaKey'>): SplitKey | null {
  if (!e.ctrlKey || !e.shiftKey || e.altKey || e.metaKey) return null;
  const digit = /^(?:Digit|Numpad)([1-4])$/.exec(e.code)?.[1];
  if (digit) return { kind: 'layout', layout: LAYOUTS[Number(digit) - 1] as Layout };
  switch (e.key) {
    case 'ArrowLeft':
      return { kind: 'move', dir: 'left' };
    case 'ArrowRight':
      return { kind: 'move', dir: 'right' };
    case 'ArrowUp':
      return { kind: 'move', dir: 'up' };
    case 'ArrowDown':
      return { kind: 'move', dir: 'down' };
    case 'Enter':
      return { kind: 'zoom' };
    default:
      return null;
  }
}

/**
 * Where the panes divide, as the share of the first column and of the
 * first row (0.5 is an equal split). Dragging a divider moves it; a
 * double click brings it back to the middle.
 */
export interface Sizes {
  col: number;
  row: number;
}

export const EQUAL: Sizes = { col: 0.5, row: 0.5 };

/** No pane narrower than this share of the space. */
export const MIN_SHARE = 0.15;

export const share = (f: number): number =>
  Number.isFinite(f) ? Math.round(Math.min(1 - MIN_SHARE, Math.max(MIN_SHARE, f)) * 1000) / 1000 : 0.5;

/** The grid tracks of a layout for these sizes; undefined keeps the stylesheet's. */
export function tracks(layout: Layout, sizes: Sizes): { gridTemplateColumns?: string; gridTemplateRows?: string } {
  const two = (f: number) => `minmax(0, ${String(f)}fr) minmax(0, ${String(Math.round((1 - f) * 1000) / 1000)}fr)`;
  return {
    ...(layout === 'cols' || layout === 'grid' ? { gridTemplateColumns: two(sizes.col) } : {}),
    ...(layout === 'rows' || layout === 'grid' ? { gridTemplateRows: two(sizes.row) } : {}),
  };
}

/** What is remembered of the split from one visit to the next: no sessions, only the shape. */
export interface SavedSplit {
  layout: Layout;
  sizes: Sizes;
}

/** A remembered split read back, with anything unknown or broken set to the default. */
export function readSaved(v: unknown): SavedSplit {
  const o = (v && typeof v === 'object' ? v : {}) as { layout?: unknown; sizes?: { col?: unknown; row?: unknown } };
  const layout = LAYOUTS.includes(o.layout as Layout) ? (o.layout as Layout) : 'one';
  const num = (x: unknown) => (typeof x === 'number' ? share(x) : 0.5);
  return { layout, sizes: { col: num(o.sizes?.col), row: num(o.sizes?.row) } };
}
