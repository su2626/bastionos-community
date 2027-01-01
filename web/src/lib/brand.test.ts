// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { applyBranding, brandTokens, contrast, inkOn, readable, THEME_SURFACES } from './brand';
import type { UIMode } from './themes';

const themes = Object.keys(THEME_SURFACES) as UIMode[];

// Accents a customer might bring: pale, saturated, dark, grey, the
// console's own.
const ACCENTS = ['#ffd400', '#ffffff', '#000000', '#1f6feb', '#e30613', '#00a650', '#777777', '#7a00ff', '#0e2841', '#e8a53a', '#f5f5dc', '#00ffff'];

describe('brandTokens', () => {
  it.each(themes)('keeps every text readable in %s', (theme) => {
    const th = THEME_SURFACES[theme];
    for (const a of ACCENTS) {
      const tk = brandTokens(theme, a);
      const hi = tk['--hi'] ?? '';
      for (const s of th.surfaces) expect(contrast(hi, s), `${a} --hi on ${s}`).toBeGreaterThanOrEqual(4.5);
      expect(contrast(tk['--on-hi'] ?? '', hi), `${a} --on-hi`).toBeGreaterThanOrEqual(4.5);
      expect(contrast(tk['--on-hi'] ?? '', tk['--hi-hover'] ?? ''), `${a} --on-hi on hover`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('keeps an accent that already reads, and sets nothing without one', () => {
    expect(brandTokens('dark', '#E8A53A')['--hi']).toBe('#e8a53a');
    expect(brandTokens('dark', undefined)).toEqual({});
    expect(brandTokens('dark', 'blue')).toEqual({});
  });

  it('darkens on light pages and lightens on dark ones', () => {
    const light = readable('#ffd400', ['#f1eee6']);
    const dark = readable('#0e2841', ['#0c0c0b']);
    expect(contrast(light, '#f1eee6')).toBeGreaterThanOrEqual(4.5);
    expect(contrast(dark, '#0c0c0b')).toBeGreaterThanOrEqual(4.5);
    expect(inkOn(['#777777'], ['#121006', '#ffffff', '#000000'])).toBe('#000000');
  });
});

describe('THEME_SURFACES', () => {
  const css = readFileSync(`${process.cwd()}/src/theme.css`, 'utf8');
  // The copies match theme.css.
  const tokens = (theme: UIMode) => {
    const block = theme === 'dark' ? /:root \{([^}]*)\}/.exec(css)?.[1] : new RegExp(`\\[data-theme='${theme}'\\] \\{([^}]*)\\}`).exec(css)?.[1];
    return Object.fromEntries([...(block ?? '').matchAll(/(--[a-z0-9-]+):\s*(#[0-9a-f]{6})/g)].map((m) => [m[1], m[2]])) as Record<string, string>;
  };
  it.each(themes)('%s matches theme.css', (theme) => {
    const th = THEME_SURFACES[theme];
    const tk = tokens(theme);
    expect(th.bg).toBe(tk['--bg']);
    expect(th.fg).toBe(tk['--fg']);
    expect(th.ink).toBe(tk['--ink']);
    expect(th.surfaces).toContain(tk['--raise']);
    expect(th.surfaces).toContain(tk['--hover']);
    expect(th.surfaces).toContain(tk['--side']);
    expect(th.hi).toBe(tk['--hi']);
  });
});

describe('applyBranding', () => {
  afterEach(() => {
    applyBranding('dark', undefined);
  });
  it('sets the tokens, the title and the icon, and takes them back', () => {
    applyBranding('light', { customized: true, accent: '#1f6feb', product_name: 'Acme Bastion', favicon: 'data:image/png;base64,AAAA' });
    const root = document.documentElement;
    expect(root.style.getPropertyValue('--hi')).not.toBe('');
    expect(document.title).toBe('Acme Bastion');
    expect(document.getElementById('brand-favicon')?.getAttribute('href')).toBe('data:image/png;base64,AAAA');
    applyBranding('light', { customized: false });
    expect(root.style.getPropertyValue('--hi')).toBe('');
    expect(document.title).toBe('BastionOS');
    expect(document.getElementById('brand-favicon')).toBeNull();
  });
});
