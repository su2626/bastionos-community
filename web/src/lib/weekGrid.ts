// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { WEEKDAYS, type ScheduleWindow, type Weekday } from './policies';

/*
 * The weekly grid of a schedule (ADR-0160): 7 days of 48 half-hours. A
 * schedule (weekly windows) and a grid convert into each other; a grid
 * becomes the fewest windows, one per run of half-hours shared by the same
 * days.
 */

export const SLOTS = 48; // half-hours in a day
export const MAX_WINDOWS = 84;

/** One row of 48 booleans per day, Monday first. */
export type Grid = boolean[][];

export function emptyGrid(): Grid {
  return WEEKDAYS.map(() => Array.from({ length: SLOTS }, () => false));
}

/** "08:30" as a slot (17); "24:00" is 48. Minutes round to the half-hour. */
export function slotOf(hm: string): number {
  const [h, m] = hm.split(':').map(Number);
  if (h === undefined || m === undefined || Number.isNaN(h) || Number.isNaN(m)) return 0;
  return Math.min(SLOTS, Math.max(0, Math.round((h * 60 + m) / 30)));
}

export function timeOf(slot: number): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(Math.floor(slot / 2))}:${slot % 2 ? '30' : '00'}`;
}

/** Whether every window starts and ends on a half-hour: the grid shows it exactly. */
export function fitsGrid(schedule: readonly ScheduleWindow[]): boolean {
  return schedule.every((w) => [w.start, w.end].every((x) => /^\d\d:(00|30)$/.test(x)));
}

export function toGrid(schedule: readonly ScheduleWindow[]): Grid {
  const g = emptyGrid();
  for (const w of schedule) {
    const a = slotOf(w.start);
    const b = slotOf(w.end);
    for (const d of w.days) {
      const row = g[WEEKDAYS.indexOf(d)];
      if (!row) continue;
      for (let s = a; s < b; s++) row[s] = true;
    }
  }
  return g;
}

/** The windows of a grid; empty when nothing (or everything) is chosen: any time. */
export function toSchedule(g: Grid): ScheduleWindow[] {
  if (g.every((row) => row.every(Boolean))) return [];
  const runs = new Map<string, Weekday[]>();
  g.forEach((row, d) => {
    for (let s = 0; s < SLOTS; s++) {
      if (!row[s]) continue;
      let e = s;
      while (e < SLOTS && row[e]) e++;
      const key = `${String(s)}-${String(e)}`;
      const days = runs.get(key) ?? [];
      days.push(WEEKDAYS[d] as Weekday);
      runs.set(key, days);
      s = e;
    }
  });
  return [...runs.entries()]
    .map(([key, days]) => {
      const [a, b] = key.split('-').map(Number) as [number, number];
      return { a, b, days };
    })
    .sort((x, y) => WEEKDAYS.indexOf(x.days[0] as Weekday) - WEEKDAYS.indexOf(y.days[0] as Weekday) || x.a - y.a)
    .map(({ a, b, days }) => ({ days, start: timeOf(a), end: b === SLOTS ? '24:00' : timeOf(b) }));
}

/** The grid with the rectangle between two cells set to on. */
export function paint(g: Grid, from: [number, number], to: [number, number], on: boolean): Grid {
  const [d0, d1] = [Math.min(from[0], to[0]), Math.max(from[0], to[0])];
  const [s0, s1] = [Math.min(from[1], to[1]), Math.max(from[1], to[1])];
  return g.map((row, d) => (d < d0 || d > d1 ? row : row.map((v, s) => (s >= s0 && s <= s1 ? on : v))));
}

export function count(g: Grid): number {
  return g.reduce((n, row) => n + row.filter(Boolean).length, 0);
}
