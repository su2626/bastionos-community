// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { WEEKDAYS, dayRuns, type ScheduleWindow, type Weekday } from '../lib/policies';
import { MAX_WINDOWS, SLOTS, count, emptyGrid, fitsGrid, paint, toGrid, toSchedule, type Grid } from '../lib/weekGrid';

/*
 * The weekly time windows of a rule as a grid (ADR-0160): a day per row, a
 * half-hour per cell. A drag paints a rectangle, on or off by the cell it
 * starts on; the arrows and space do the same from the keyboard.
 */

interface Props {
  value: ScheduleWindow[];
  onChange: (s: ScheduleWindow[]) => void;
  label: string;
}

const WORK_HOURS = (): Grid => paint(emptyGrid(), [0, 16], [4, 35], true); // Mon–Fri 08:00–18:00

export function WeekGrid({ value, onChange, label }: Props) {
  const t = useT();
  const [grid, setGrid] = useState<Grid>(() => toGrid(value));
  const [drag, setDrag] = useState<{ from: [number, number]; to: [number, number]; on: boolean } | null>(null);
  const [focus, setFocus] = useState<[number, number]>([0, 16]);
  const ref = useRef<HTMLDivElement>(null);
  const exact = fitsGrid(value);
  const dayName = (d: Weekday) => t(`day.${d}` as Key);

  const commit = (g: Grid) => {
    setGrid(g);
    onChange(toSchedule(g));
  };
  const cellAt = (e: PointerEvent): [number, number] | null => {
    const body = ref.current;
    if (!body) return null;
    const r = body.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) return null;
    const d = Math.floor(((e.clientY - r.top) / r.height) * 7);
    const s = Math.floor(((e.clientX - r.left) / r.width) * SLOTS);
    return [Math.min(6, Math.max(0, d)), Math.min(SLOTS - 1, Math.max(0, s))];
  };
  const down = (e: PointerEvent<HTMLDivElement>) => {
    const c = cellAt(e);
    if (!c || e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setFocus(c);
    setDrag({ from: c, to: c, on: !grid[c[0]]?.[c[1]] });
  };
  const move = (e: PointerEvent) => {
    if (!drag) return;
    const c = cellAt(e);
    if (c && (c[0] !== drag.to[0] || c[1] !== drag.to[1])) setDrag({ ...drag, to: c });
  };
  const up = () => {
    if (!drag) return;
    commit(paint(grid, drag.from, drag.to, drag.on));
    setDrag(null);
  };
  const key = (e: KeyboardEvent) => {
    const [d, s] = focus;
    const moves: Record<string, [number, number]> = {
      ArrowUp: [Math.max(0, d - 1), s],
      ArrowDown: [Math.min(6, d + 1), s],
      ArrowLeft: [d, Math.max(0, s - 1)],
      ArrowRight: [d, Math.min(SLOTS - 1, s + 1)],
      Home: [d, 0],
      End: [d, SLOTS - 1],
    };
    const next = moves[e.key];
    if (next) {
      e.preventDefault();
      setFocus(next);
      // Shift carries the cell's state along, as a drag does.
      if (e.shiftKey) commit(paint(grid, next, next, Boolean(grid[d]?.[s])));
    } else if (e.key === ' ' || e.key === 'Enter') {
      e.preventDefault();
      commit(paint(grid, focus, focus, !grid[d]?.[s]));
    }
  };

  const shown = drag ? paint(grid, drag.from, drag.to, drag.on) : grid;
  const windows = toSchedule(shown);
  const n = count(shown);
  const summary =
    n === 0 || n === 7 * SLOTS
      ? t('policies.anyTime')
      : windows.map((w) => `${dayRuns(w.days, (x) => dayName(x).slice(0, 3))} ${w.start}–${w.end}`).join(' · ');

  return (
    <div className="wgrid" role="group" aria-label={label}>
      <div className="wgrid-head" aria-hidden="true">
        {Array.from({ length: 24 }, (_, h) => (
          <span key={h}>{h % 3 === 0 ? String(h).padStart(2, '0') : ''}</span>
        ))}
      </div>
      <div className="wgrid-days" aria-hidden="true">
        {WEEKDAYS.map((d) => (
          <span key={d}>{dayName(d).slice(0, 3)}</span>
        ))}
      </div>
      <div
        ref={ref}
        className={`wgrid-cells${drag ? ' painting' : ''}`}
        role="grid"
        tabIndex={0}
        aria-label={label}
        aria-activedescendant={`wg-${String(focus[0])}-${String(focus[1])}`}
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={() => { setDrag(null); }}
        onKeyDown={key}
      >
        {shown.map((row, d) => (
          <div key={d} role="row">
            {row.map((on, s) => (
              <span
                key={s}
                id={`wg-${String(d)}-${String(s)}`}
                role="gridcell"
                aria-selected={on}
                aria-label={`${dayName(WEEKDAYS[d] as Weekday)} ${String(Math.floor(s / 2)).padStart(2, '0')}:${s % 2 ? '30' : '00'}`}
                className={[on ? 'on' : '', s % 2 ? 'half' : '', focus[0] === d && focus[1] === s ? 'at' : ''].filter(Boolean).join(' ') || undefined}
              />
            ))}
          </div>
        ))}
      </div>
      <div className="wgrid-foot">
        <span className="wgrid-sum">
          {summary}
          {windows.length > MAX_WINDOWS && <span className="bad"> {t('grid.tooMany', { n: MAX_WINDOWS })}</span>}
          {!exact && <span className="f"> {t('grid.rounded')}</span>}
        </span>
        <button type="button" className="btn" onClick={() => { commit(WORK_HOURS()); }}>
          {t('grid.workHours')}
        </button>
        <button type="button" className="btn" onClick={() => { commit(emptyGrid()); }}>
          {t('grid.clear')}
        </button>
      </div>
    </div>
  );
}
