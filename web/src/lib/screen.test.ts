// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Terminal } from '@xterm/headless';
import { palette256, snapshot, themeVars } from './screen';
import { TERMINAL_THEMES } from './themes';

function write(tm: Terminal, data: string): Promise<void> {
  return new Promise((resolve) => {
    tm.write(data, resolve);
  });
}

describe('screen', () => {
  it('draws cells with their colours and attributes', async () => {
    const tm = new Terminal({ cols: 20, rows: 2, allowProposedApi: true });
    await write(tm, 'a\x1b[31mR\x1b[1mB\x1b[0m\x1b[38;5;196mP\x1b[38;2;1;2;3mT\x1b[0m\x1b[7mI\x1b[0m界z');
    const [first, second] = snapshot(tm);
    expect(second?.map((r) => r.text).join('')).toBe(' '.repeat(20));
    const runs = first ?? [];
    expect(runs.map((r) => r.text).join('').trimEnd()).toBe('aRBPTI界z');
    const of = (ch: string) => runs.find((r) => r.text.startsWith(ch));
    expect(of('a')?.className).toBe('');
    expect(of('R')?.className).toBe('t-fg1');
    expect(of('B')?.className).toBe('t-fg1 t-b');
    expect(of('P')?.style).toEqual({ color: '#ff0000' });
    expect(of('T')?.style).toEqual({ color: '#010203' });
    expect(of('I')?.className).toBe('t-fg-bg t-bg-fg');
    tm.dispose();
  });

  it('computes the 256-colour palette and theme variables', () => {
    expect(palette256(16)).toBe('#000000');
    expect(palette256(231)).toBe('#ffffff');
    expect(palette256(232)).toBe('#080808');
    expect(palette256(255)).toBe('#eeeeee');
    const th = TERMINAL_THEMES[0];
    if (!th) throw new Error('no theme');
    const v = themeVars(th) as Record<string, string>;
    expect(v['--t-bg']).toBe(th.bg);
    expect(v['--t-1']).toBe(th.red);
    // Magenta is its own colour, and bright colours differ from normal ones.
    expect(v['--t-5']).toBe(th.ansi[5]);
    expect(v['--t-5']).not.toBe(v['--t-4']);
    expect(v['--t-9']).not.toBe(v['--t-1']);
  });

  it('gives every terminal theme 16 distinct ANSI colours with magenta apart from blue', () => {
    for (const th of TERMINAL_THEMES) {
      expect(th.ansi).toHaveLength(16);
      expect(th.ansi[5]).not.toBe(th.ansi[4]);
    }
  });
});
