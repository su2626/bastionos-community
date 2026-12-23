// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { emptyGrid, fitsGrid, paint, slotOf, toGrid, toSchedule } from './weekGrid';
import { splitAddresses } from './policies';

describe('weekGrid', () => {
  it('turns windows into a grid and back', () => {
    const s = [{ days: ['mon', 'tue', 'wed', 'thu', 'fri'] as const, start: '08:00', end: '18:00' }].map((w) => ({ ...w, days: [...w.days] }));
    expect(toSchedule(toGrid(s))).toEqual(s);
  });
  it('merges the days of a run and splits the others', () => {
    let g = paint(emptyGrid(), [0, 16], [4, 35], true); // Mon–Fri 08–18
    g = paint(g, [5, 18], [5, 23], true); // Sat 09–12
    g = paint(g, [2, 24], [2, 25], false); // Wed lunch off
    expect(toSchedule(g)).toEqual([
      { days: ['mon', 'tue', 'thu', 'fri'], start: '08:00', end: '18:00' },
      { days: ['wed'], start: '08:00', end: '12:00' },
      { days: ['wed'], start: '13:00', end: '18:00' },
      { days: ['sat'], start: '09:00', end: '12:00' },
    ]);
  });
  it('ends a day at 24:00 and reads everything as any time', () => {
    const late = paint(emptyGrid(), [6, 44], [6, 47], true);
    expect(toSchedule(late)).toEqual([{ days: ['sun'], start: '22:00', end: '24:00' }]);
    expect(toSchedule(paint(emptyGrid(), [0, 0], [6, 47], true))).toEqual([]);
  });
  it('rounds what the grid cannot show', () => {
    expect(slotOf('08:20')).toBe(17);
    expect(fitsGrid([{ days: ['mon'], start: '08:20', end: '09:00' }])).toBe(false);
    expect(fitsGrid([{ days: ['mon'], start: '08:30', end: '24:00' }])).toBe(true);
  });
  it('splits networks and ranges', () => {
    expect(splitAddresses('10.0.0.0/8\n10.1.0.1 - 10.1.0.50, 192.0.2.7')).toEqual({ cidrs: ['10.0.0.0/8', '192.0.2.7'], ranges: ['10.1.0.1-10.1.0.50'] });
  });
});
