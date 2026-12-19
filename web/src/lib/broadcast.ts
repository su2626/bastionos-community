// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Broadcast of the web terminal (ADR-0148): what the user types in one
// terminal, the source, is sent to up to three others, its targets, as if
// typed in each. Every terminal keeps its own connection, so the gateway
// checks, records and reports the keys on each as on any other: command
// policies, reviews, recording and audit apply target by target. The
// group is an ID the console draws and gives the gateway, which only marks
// the lines reported meanwhile. These functions keep who is in it.

import type { Split } from './split';

/** At most four terminals in a broadcast, as many as the panes on screen. */
export const MAX_TARGETS = 3;

/** A broadcast: its group, the tab typed in and the tabs that follow. */
export interface Cast {
  group: string;
  source: string;
  targets: string[];
}

/** A broadcast from source to targets, at most MAX_TARGETS of them; null without any. */
export function start(source: string, targets: readonly string[], group: string): Cast | null {
  const kept = [...new Set(targets)].filter((k) => k && k !== source).slice(0, MAX_TARGETS);
  return source && kept.length > 0 ? { group, source, targets: kept } : null;
}

/** The group a tab is in, '' when none. */
export function groupOf(c: Cast | null, key: string): string {
  return c && (c.source === key || c.targets.includes(key)) ? c.group : '';
}

/** The role of a tab in a broadcast. */
export function roleOf(c: Cast | null, key: string): 'source' | 'target' | '' {
  if (!c) return '';
  if (c.source === key) return 'source';
  return c.targets.includes(key) ? 'target' : '';
}

/** A tab left (closed, or no longer a terminal): the broadcast without it, null if it ends. */
export function without(c: Cast | null, key: string): Cast | null {
  if (!c) return null;
  if (c.source === key) return null;
  if (!c.targets.includes(key)) return c;
  const targets = c.targets.filter((k) => k !== key);
  return targets.length > 0 ? { ...c, targets } : null;
}

/** Ticks or unticks a target; a fourth one is refused. */
export function toggle(targets: readonly string[], key: string): string[] {
  if (targets.includes(key)) return targets.filter((k) => k !== key);
  return targets.length >= MAX_TARGETS ? [...targets] : [...targets, key];
}

/**
 * The panes that show the whole broadcast: two side by side, else the grid
 * of four, the source first with the keys.
 */
export function castSplit(c: Cast): Split {
  const keys = [c.source, ...c.targets];
  if (keys.length <= 2) return { layout: 'cols', panes: [keys[0] ?? '', keys[1] ?? ''], focus: 0 };
  const panes = [...keys];
  while (panes.length < 4) panes.push('');
  return { layout: 'grid', panes, focus: 0 };
}
