// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import type { UITheme } from './themes';

// The console in the customer's colours (ADR-0104), Enterprise Basic. The
// branding is public (the sign-in page shows it); the Community build
// always answers BastionOS's own.

export type Branding = Schemas['Branding'];
export type BrandingUpdate = Schemas['BrandingUpdate'];
export type BannerLevel = Schemas['BannerLevel'];

export const PRODUCT = 'BastionOS';

/** Limits of the contract, once decoded. */
export const MAX_LOGO_BYTES = 192 * 1024;
export const MAX_FAVICON_BYTES = 64 * 1024;

export function useBranding() {
  return useQuery({
    queryKey: ['branding'],
    queryFn: ({ signal }) => api<Branding>('GET', '/branding', undefined, signal),
    staleTime: 5 * 60_000,
    retry: false,
  });
}

export function useSetBranding() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (b: BrandingUpdate) => api<Branding>('PUT', '/installation/branding', b),
    onSuccess: (b) => {
      client.setQueryData(['branding'], b);
    },
  });
}

export function useResetBranding() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => api<Branding>('DELETE', '/installation/branding'),
    onSuccess: (b) => {
      client.setQueryData(['branding'], b);
    },
  });
}

/** The product's name as the bars show it. */
export function productName(b: Branding | undefined): string {
  return b?.product_name ?? PRODUCT;
}

// --- colour -----------------------------------------------------------

type RGB = readonly [number, number, number];

export function parseHex(hex: string): RGB | undefined {
  const m = /^#([0-9a-f]{6})$/i.exec(hex.trim());
  if (!m?.[1]) return undefined;
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function toHex([r, g, b]: RGB): string {
  return `#${[r, g, b].map((c) => Math.round(Math.min(255, Math.max(0, c))).toString(16).padStart(2, '0')).join('')}`;
}

function rgb(hex: string): RGB {
  const c = parseHex(hex);
  if (!c) throw new Error(`not a colour: ${hex}`);
  return c;
}

/** WCAG 2 relative luminance. */
export function luminance(hex: string): number {
  const [r, g, b] = rgb(hex).map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  }) as unknown as RGB;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** WCAG 2 contrast ratio, 1 to 21. */
export function contrast(a: string, b: string): number {
  const la = luminance(a);
  const lb = luminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

/** a mixed with b: t = 0 is a, 1 is b (sRGB). */
export function mix(a: string, b: string, t: number): string {
  const x = rgb(a);
  const y = rgb(b);
  return toHex([x[0] + (y[0] - x[0]) * t, x[1] + (y[1] - x[1]) * t, x[2] + (y[2] - x[2]) * t]);
}

const minContrast = (c: string, on: readonly string[]) => Math.min(...on.map((s) => contrast(c, s)));

/**
 * The shade of c closest to it that reads at `min` on every surface: moved
 * toward white on dark surfaces, toward black on light ones, by small
 * steps. c itself when it already reads.
 */
export function readable(c: string, surfaces: readonly string[], min = 4.5): string {
  if (minContrast(c, surfaces) >= min) return c;
  const dark = Math.max(...surfaces.map(luminance)) < 0.18;
  const to = dark ? '#ffffff' : '#000000';
  for (let t = 0.04; t < 1; t += 0.04) {
    const s = mix(c, to, t);
    if (minContrast(s, surfaces) >= min) return s;
  }
  return to;
}

/**
 * The text colour for a fill: the first of the candidates that reads at
 * 4.5 on every fill, else the one that reads best. With black and white
 * among them, one always reaches 4.5 on a single fill.
 */
export function inkOn(fills: readonly string[], candidates: readonly string[]): string {
  const first = candidates.find((c) => minContrast(c, fills) >= 4.5);
  if (first) return first;
  return [...candidates].sort((a, b) => minContrast(b, fills) - minContrast(a, fills))[0] ?? '#000000';
}

/** A hover shade of a fill that keeps its text readable. */
function hoverOf(fill: string, ink: string): string {
  // Lighter under dark text, darker under light text.
  const to = luminance(ink) < 0.5 ? '#ffffff' : '#000000';
  for (let t = 0.16; t > 0; t -= 0.04) {
    const h = mix(fill, to, t);
    if (contrast(h, ink) >= 4.5) return h;
  }
  return fill;
}

// --- themes -----------------------------------------------------------

/**
 * The surfaces of each theme that accent text sits on, and its own ink.
 * Copies of theme.css (brand.test.ts checks them). The high-contrast
 * theme keeps its own colours: it is there for those who need them.
 */
export interface ThemeSurfaces {
  skin: 'console' | 'classic';
  bg: string;
  fg: string;
  ink: string;
  /** The theme's own accent, --hi (and the classic top bar's). */
  hi: string;
  surfaces: readonly string[];
}

export const THEME_SURFACES: Partial<Record<UITheme, ThemeSurfaces>> = {
  amber: { skin: 'console', bg: '#0c0c0b', fg: '#dcd8cc', ink: '#121006', hi: '#e8a53a', surfaces: ['#0c0c0b', '#131311', '#191815'] },
  slate: { skin: 'console', bg: '#0f1216', fg: '#d5dbe3', ink: '#06101f', hi: '#7fb2ff', surfaces: ['#0f1216', '#151a20', '#18202a'] },
  phosphor: { skin: 'console', bg: '#070b08', fg: '#bfe9c7', ink: '#03120a', hi: '#5fe08a', surfaces: ['#070b08', '#0d140f', '#0f1a12'] },
  paper: { skin: 'console', bg: '#f4f1e8', fg: '#1d1c18', ink: '#f4f1e8', hi: '#1d1c18', surfaces: ['#f4f1e8', '#ebe7db', '#e7e2d4'] },
  classic: { skin: 'classic', bg: '#f1eee6', fg: '#1d1c18', ink: '#fbfaf6', hi: '#e8a53a', surfaces: ['#f1eee6', '#fbfaf6', '#f3eddf', '#efebe0', '#f6f3ec'] },
  'classic-dark': { skin: 'classic', bg: '#0c0c0b', fg: '#dcd8cc', ink: '#121006', hi: '#e8a53a', surfaces: ['#0c0c0b', '#131311', '#1b1a17', '#191815', '#0f0f0d'] },
};

/** The tokens branding sets: the ones derived from the accent. */
export const BRAND_TOKENS = [
  '--hi', '--hi-hover', '--on-hi',
  '--amber', '--amber-hover', '--on-amber', '--top', '--top-fg', '--top-dim', '--top-hover', '--top-rule',
  '--mark', '--bar', '--sel', '--acc-l', '--acc-m',
] as const;

export type BrandTokens = Partial<Record<(typeof BRAND_TOKENS)[number], string>>;

/**
 * The accent's tokens for a theme, every text at WCAG AA (4.5:1) on what
 * it sits on: links and figures on the page's surfaces, text on the
 * status bar, the top bar, the main buttons and selections. Nothing for
 * the high-contrast theme, nor without an accent.
 */
export function brandTokens(theme: UITheme, accent: string | undefined): BrandTokens {
  const th = THEME_SURFACES[theme];
  if (!th || !accent || !parseHex(accent)) return {};
  const a = accent.toLowerCase();
  const hi = readable(a, th.surfaces);
  const dark = luminance(th.bg) < 0.18;
  const hiHover = readable(mix(hi, dark ? '#ffffff' : '#000000', 0.18), th.surfaces);
  const onHi = inkOn([hi, hiHover], [th.ink, dark ? '#000000' : '#ffffff', dark ? '#ffffff' : '#000000']);
  const out: BrandTokens = { '--hi': hi, '--hi-hover': hiHover, '--on-hi': onHi };
  if (th.skin === 'classic') {
    // The top bar and the main buttons wear the accent itself.
    const onA = inkOn([a], ['#121006', '#ffffff', '#000000']);
    const aHover = hoverOf(a, onA);
    const dim = mix(onA, a, 0.28);
    // Marks and bars are not text: 3:1 on the page (WCAG 1.4.11).
    const mark = contrast(a, th.bg) >= 3 ? a : hi;
    // A tint for selections that keeps the text at least at 7:1.
    let sel = th.bg;
    for (const t of [0.18, 0.14, 0.1, 0.06]) {
      const s = mix(th.bg, a, t);
      if (contrast(th.fg, s) >= 7) {
        sel = s;
        break;
      }
    }
    Object.assign(out, {
      '--amber': a, '--amber-hover': aHover, '--on-amber': onA,
      '--top': a, '--top-fg': onA, '--top-dim': contrast(dim, a) >= 4.5 ? dim : onA, '--top-hover': aHover,
      '--top-rule': luminance(onA) < 0.5 ? 'rgb(0 0 0 / 22%)' : 'rgb(255 255 255 / 26%)',
      '--mark': mark, '--bar': mark, '--sel': sel,
      '--acc-l': mix(th.bg, a, dark ? 0.1 : 0.08), '--acc-m': mix(th.bg, a, 0.42),
    } satisfies BrandTokens);
  }
  return out;
}

/**
 * The fill of the bar that carries the product's name: the status bar
 * (--hi) in the console layout, the top bar (--top) in the classic one.
 */
export function barFill(theme: UITheme, accent: string | undefined): string {
  const tokens = brandTokens(theme, accent);
  const th = THEME_SURFACES[theme];
  return tokens['--top'] ?? tokens['--hi'] ?? th?.hi ?? '#38e1ff';
}

/** Does the fill read better with a dark text (so it takes the light-background logo)? */
export function lightFill(fill: string): boolean {
  return contrast(fill, '#000000') >= contrast(fill, '#ffffff');
}

/** The logo for a background: the one made for it, else the other one. */
export function logoFor(b: Branding | undefined, lightBackground: boolean): string | undefined {
  if (!b) return undefined;
  return lightBackground ? (b.logo ?? b.logo_dark) : (b.logo_dark ?? b.logo);
}

const FAVICON_ID = 'brand-favicon';

/**
 * Applies the branding to the document: the accent's tokens on <html>
 * (inline custom properties, which the Content-Security-Policy allows,
 * unlike a <style> element), the tab's title and icon.
 */
export function applyBranding(theme: UITheme, b: Branding | undefined) {
  const root = document.documentElement;
  const tokens = brandTokens(theme, b?.accent);
  for (const k of BRAND_TOKENS) {
    const v = tokens[k];
    if (v) root.style.setProperty(k, v);
    else root.style.removeProperty(k);
  }
  root.toggleAttribute('data-branded', b?.customized === true);
  document.title = productName(b);
  let link = document.getElementById(FAVICON_ID) as HTMLLinkElement | null;
  if (b?.favicon) {
    if (!link) {
      link = document.createElement('link');
      link.id = FAVICON_ID;
      link.rel = 'icon';
      document.head.appendChild(link);
    }
    link.href = b.favicon;
    // The installation's icon wins over BastionOS's.
    document.querySelectorAll<HTMLLinkElement>('link[rel="icon"]:not(#brand-favicon)').forEach((l) => {
      l.media = 'not all';
    });
  } else if (link) {
    link.remove();
    document.querySelectorAll<HTMLLinkElement>('link[rel="icon"]').forEach((l) => {
      l.removeAttribute('media');
    });
  }
}

/** The theme the document wears now: the signed-in user's, else the default. */
export function currentTheme(): UITheme {
  return (document.documentElement.dataset.theme as UITheme | undefined) ?? 'amber';
}

/** Reads an image file as a data: URI. */
export function readDataURI(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      resolve(typeof r.result === 'string' ? r.result : '');
    };
    r.onerror = () => {
      reject(r.error ?? new Error('read failed'));
    };
    r.readAsDataURL(file);
  });
}
