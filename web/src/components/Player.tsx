// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Terminal } from '@xterm/headless';
import { Watermark } from './Watermark';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useT } from '../lib/i18n';
import { capIdle, cappedPosition, eventsUntil, parseSize, type Cast } from '../lib/recordings';
import { snapshot, themeVars, type ScreenRows } from '../lib/screen';
import type { TerminalThemeInfo } from '../lib/themes';

/** Pauses longer than this many seconds are shortened in the replay. */
export const IDLE_LIMIT = 2;
const SPEEDS = [1, 2, 4, 8] as const;

function clock(s: number): string {
  const total = Math.floor(s);
  const m = Math.floor(total / 60);
  return `${String(m).padStart(2, '0')}:${String(total % 60).padStart(2, '0')}`;
}

function writeAsync(tm: Terminal, data: string): Promise<void> {
  return new Promise((resolve) => {
    tm.write(data, resolve);
  });
}

/**
 * Replays an asciicast recording: play, pause, speed and a position bar.
 * The terminal is emulated without input (nothing typed reaches anything)
 * and drawn as text.
 */
export function Player({
  cast: original,
  theme,
  label,
  start,
}: {
  cast: Cast;
  theme: TerminalThemeInfo;
  label: string;
  /** Opens the replay at this moment of the recording, in seconds (a search hit, ADR-0122). */
  start?: number | undefined;
}) {
  const t = useT();
  const [cast] = useState(() => capIdle(original, IDLE_LIMIT));
  const [pos, setPos] = useState(() => (start ? cappedPosition(original, cast, start) : 0));
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(1);
  const [rows, setRows] = useState<ScreenRows>([]);
  const posRef = useRef(0);
  const term = useRef<Terminal | null>(null);
  // Index of the next event to write to the terminal.
  const written = useRef(0);
  // Renders run one after the other: writes are asynchronous.
  const queue = useRef<Promise<void>>(Promise.resolve());

  useEffect(() => {
    const tm = new Terminal({ cols: cast.width, rows: cast.height, scrollback: 0, allowProposedApi: true });
    term.current = tm;
    written.current = 0;
    return () => {
      term.current = null;
      tm.dispose();
    };
  }, [cast]);

  /** Brings the screen to position p: forwards by writing, backwards by replaying from the start. */
  const render = useCallback(
    (p: number) => {
      queue.current = queue.current.then(async () => {
        const tm = term.current;
        if (!tm) return;
        const until = eventsUntil(cast, p);
        if (until < written.current) {
          tm.reset();
          tm.resize(cast.width, cast.height);
          written.current = 0;
        }
        let out = '';
        for (let i = written.current; i < until; i++) {
          const e = cast.events[i];
          if (!e) break;
          if (e.kind === 'o') {
            out += e.data;
            continue;
          }
          const size = parseSize(e.data);
          if (size) {
            if (out) await writeAsync(tm, out);
            out = '';
            if (term.current !== tm) return;
            tm.resize(size.cols, size.rows);
          }
        }
        if (out) await writeAsync(tm, out);
        if (term.current !== tm) return;
        written.current = until;
        setRows(snapshot(tm));
      });
    },
    [cast],
  );

  useEffect(() => {
    posRef.current = pos;
    render(pos);
  }, [pos, render]);

  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const dt = ((now - last) / 1000) * speed;
      last = now;
      const next = Math.min(cast.duration, posRef.current + dt);
      posRef.current = next;
      setPos(next);
      if (next >= cast.duration) {
        setPlaying(false);
        return;
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(frame);
    };
  }, [playing, speed, cast.duration]);

  const toggle = () => {
    if (!playing && pos >= cast.duration) setPos(0);
    setPlaying(!playing);
  };

  return (
    <div className="player">
      <div className="player-screen" style={themeVars(theme)}>
        <pre className="term" role="img" aria-label={label}>
          {rows.map((runs, y) => (
            // Rows and runs are positions on the screen: the index is their identity.
            <span key={y} className="term-row">
              {runs.map((r, x) => (
                <span key={x} className={r.className || undefined} style={r.style}>
                  {r.text}
                </span>
              ))}
            </span>
          ))}
        </pre>
        <Watermark detail={label} />
      </div>
      <div className="player-bar">
        <button type="button" className="btn" onClick={toggle} aria-pressed={playing}>
          {playing ? t('rec.pause') : t('rec.play')}
        </button>
        <input
          type="range"
          className="player-pos"
          min={0}
          max={cast.duration}
          step={0.1}
          value={pos}
          aria-label={t('rec.position')}
          onChange={(e) => { setPos(Number(e.target.value)); }}
        />
        <span className="d">
          {clock(pos)} / {clock(cast.duration)}
        </span>
        <span className="tabs" role="group" aria-label={t('rec.speed')}>
          {SPEEDS.map((s) => (
            <button
              key={s}
              type="button"
              className={`tab${s === speed ? ' on' : ''}`}
              aria-pressed={s === speed}
              onClick={() => { setSpeed(s); }}
            >
              ×{s}
            </button>
          ))}
        </span>
        <button type="button" className="btn" onClick={() => { setPlaying(false); setPos(cast.duration); }}>
          {t('rec.end')}
        </button>
      </div>
      <p className="f">{t('rec.idleNote', { s: IDLE_LIMIT })}</p>
    </div>
  );
}
