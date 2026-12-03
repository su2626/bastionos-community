// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { IBufferCell, Terminal } from '@xterm/headless';
import type { CSSProperties } from 'react';
import type { TerminalThemeInfo } from './themes';

// The terminal is emulated by xterm.js without a DOM (@xterm/headless,
// whose buffer API needs allowProposedApi) and drawn here with React:
// classes from app.css for the 16 base colours and the theme, CSSOM
// properties for 256-colour and true-colour cells. The xterm.js DOM
// renderer injects <style> elements, which the console's
// Content-Security-Policy (style-src 'self') refuses.

/** A run of cells with the same look. */
export interface Run {
  text: string;
  className: string;
  style?: CSSProperties;
}

export type ScreenRows = Run[][];

const CUBE = [0, 95, 135, 175, 215, 255];

/** Colour of palette entries 16 to 255 (6×6×6 cube, then grey ramp). */
export function palette256(n: number): string {
  const hex = (v: number) => v.toString(16).padStart(2, '0');
  if (n >= 232) {
    const g = 8 + (n - 232) * 10;
    return `#${hex(g)}${hex(g)}${hex(g)}`;
  }
  const i = n - 16;
  return `#${hex(CUBE[Math.floor(i / 36)] ?? 0)}${hex(CUBE[Math.floor(i / 6) % 6] ?? 0)}${hex(CUBE[i % 6] ?? 0)}`;
}

function rgb(v: number): string {
  return `#${v.toString(16).padStart(6, '0')}`;
}

type Colour = { cls?: string; css?: string };

function fgOf(cell: IBufferCell): Colour {
  if (cell.isFgRGB()) return { css: rgb(cell.getFgColor()) };
  if (cell.isFgPalette()) {
    const n = cell.getFgColor();
    return n < 16 ? { cls: `t-fg${String(n)}` } : { css: palette256(n) };
  }
  return {};
}

function bgOf(cell: IBufferCell): Colour {
  if (cell.isBgRGB()) return { css: rgb(cell.getBgColor()) };
  if (cell.isBgPalette()) {
    const n = cell.getBgColor();
    return n < 16 ? { cls: `t-bg${String(n)}` } : { css: palette256(n) };
  }
  return {};
}

/** The same colour used on the other side (foreground or background); undefined for the default. */
function recolour(c: Colour, from: string, to: string): Colour | undefined {
  if (c.css) return { css: c.css };
  if (c.cls) return { cls: c.cls.replace(from, to) };
  return undefined;
}

function look(cell: IBufferCell): { className: string; style?: CSSProperties } {
  let fg = fgOf(cell);
  let bg = bgOf(cell);
  if (cell.isInverse()) {
    // Swapped; a default colour becomes the theme's other default.
    const f = fg;
    fg = recolour(bg, 't-bg', 't-fg') ?? { cls: 't-fg-bg' };
    bg = recolour(f, 't-fg', 't-bg') ?? { cls: 't-bg-fg' };
  }
  const cls: string[] = [];
  if (fg.cls) cls.push(fg.cls);
  if (bg.cls) cls.push(bg.cls);
  if (cell.isBold()) cls.push('t-b');
  if (cell.isDim()) cls.push('t-dim');
  if (cell.isItalic()) cls.push('t-i');
  if (cell.isUnderline()) cls.push('t-u');
  if (cell.isStrikethrough()) cls.push('t-s');
  if (cell.isInvisible()) cls.push('t-hide');
  const style: CSSProperties = {};
  if (fg.css) style.color = fg.css;
  if (bg.css) style.backgroundColor = bg.css;
  return { className: cls.join(' '), ...(fg.css || bg.css ? { style } : {}) };
}

/** A suggestion drawn on the screen: text from column x of row y, dimmed (lib/suggest.ts). */
export interface Ghost {
  x: number;
  y: number;
  text: string;
}

/**
 * The visible screen of the terminal, as runs of cells with the same look.
 * With cursor (a position on the screen), that cell gets its own run with
 * the class t-cur. With ghost, its characters take the place of the cells
 * they cover, with the class t-ghost, up to the end of the row.
 */
export function snapshot(term: Terminal, cursor?: { x: number; y: number }, ghost?: Ghost): ScreenRows {
  const buf = term.buffer.active;
  const rows: ScreenRows = [];
  const cell = buf.getNullCell();
  const shadow = ghost ? Array.from(ghost.text) : [];
  for (let y = 0; y < term.rows; y++) {
    const line = buf.getLine(buf.viewportY + y);
    const runs: Run[] = [];
    if (line) {
      let key = '';
      for (let x = 0; x < term.cols; x++) {
        line.getCell(x, cell);
        if (cell.getWidth() === 0) continue; // second half of a wide character
        const g = ghost && ghost.y === y && x >= ghost.x ? shadow[x - ghost.x] : undefined;
        const l = g === undefined ? look(cell) : { className: 't-ghost' };
        if (cursor && cursor.y === y && cursor.x === x) l.className = l.className ? `${l.className} t-cur` : 't-cur';
        const k = l.className + '|' + (l.style ? JSON.stringify(l.style) : '');
        const ch = g ?? (cell.getChars() || ' ');
        const last = runs.at(-1);
        if (last && k === key) last.text += ch;
        else runs.push({ text: ch, ...l });
        key = k;
      }
    }
    rows.push(runs);
  }
  return rows;
}

/** CSS variables of a terminal theme: --t-bg, --t-fg, --t-dim and the 16 base colours. */
export function themeVars(t: TerminalThemeInfo): CSSProperties {
  const vars: Record<string, string> = { '--t-bg': t.bg, '--t-fg': t.fg, '--t-dim': t.dim };
  for (let i = 0; i < 16; i++) vars[`--t-${String(i)}`] = t.ansi[i] ?? t.fg;
  return vars;
}
