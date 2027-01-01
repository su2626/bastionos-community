// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { api, type Schemas } from './http';
import type { Key } from './messages';

// Web terminal (EP-SSH-02, ADR-0026). The console asks the control plane
// for a single-use ticket, then opens a WebSocket on /terminal/ws, served
// by the SSH gateway behind the same origin. The first message starts the
// terminal with the ticket; binary messages then carry the terminal, and
// text messages are control messages.

export type TerminalTicket = Schemas['TerminalTicket'];

/** Asks for a ticket for account@asset in org. */
export function createTicket(org: string, account: string, asset: string, mode: 'ssh' | 'sftp' | 'rdp' | 'vnc' | 'sql' | 'telnet' | 'web' = 'ssh'): Promise<TerminalTicket> {
  return api<TerminalTicket>('POST', `/orgs/${org}/terminal-tickets`, mode === 'ssh' ? { account, asset } : { account, asset, mode });
}

/** Asks for a ticket a native RDP client redeems at the gateway (ADR-0109): five minutes, once. */
export function createNativeTicket(org: string, account: string, asset: string, mode: 'rdp' | 'vnc'): Promise<TerminalTicket> {
  return api<TerminalTicket>('POST', `/orgs/${org}/terminal-tickets`, { account, asset, mode, client: 'native' });
}

/** Splits "account@asset" at its last "@"; null when either side is empty. */
export function parseTarget(s: string): { account: string; asset: string } | null {
  const v = s.trim();
  const i = v.lastIndexOf('@');
  if (i <= 0 || i === v.length - 1) return null;
  return { account: v.slice(0, i), asset: v.slice(i + 1) };
}

/** URL of the gateway's WebSocket, on the page's own origin. */
export function terminalURL(loc: Pick<Location, 'protocol' | 'host'> = window.location): string {
  return `${loc.protocol === 'https:' ? 'wss' : 'ws'}://${loc.host}/terminal/ws`;
}

/** A control message of the gateway. */
export type Control =
  | { type: 'ready'; asset?: string; account?: string; connection?: string; recorded?: boolean; mode?: string; home?: string; actions?: string[]; link?: string }
  | { type: 'exit'; status?: number; reason?: string }
  | { type: 'error'; code: string; message?: string };

export function parseControl(data: string): Control | null {
  try {
    const m = JSON.parse(data) as { type?: unknown; code?: unknown };
    if (m.type === 'ready' || m.type === 'exit') return m as Control;
    if (m.type === 'error' && typeof m.code === 'string') return m as Control;
  } catch {
    // Not a control message.
  }
  return null;
}

/** What a key sends, as xterm encodes it; enough of KeyboardEvent. */
export interface KeyPress {
  key: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}

const CURSOR: Record<string, string> = { ArrowUp: 'A', ArrowDown: 'B', ArrowRight: 'C', ArrowLeft: 'D', Home: 'H', End: 'F' };
const TILDE: Record<string, number> = {
  Insert: 2, Delete: 3, PageUp: 5, PageDown: 6,
  F5: 15, F6: 17, F7: 18, F8: 19, F9: 20, F10: 21, F11: 23, F12: 24,
};
const SS3: Record<string, string> = { F1: 'P', F2: 'Q', F3: 'R', F4: 'S' };

/** The xterm modifier parameter: 1 + shift + 2·alt + 4·ctrl; 1 is none. */
function modifier(e: KeyPress): number {
  return 1 + (e.shiftKey ? 1 : 0) + (e.altKey ? 2 : 0) + (e.ctrlKey ? 4 : 0);
}

/**
 * The bytes a key sends to the terminal, or null when the key is left to
 * the browser: plain characters arrive through the input event (which
 * handles dead keys and input methods), and Meta shortcuts stay the
 * browser's. appCursor is the application cursor mode (DECCKM).
 */
export function keyBytes(e: KeyPress, appCursor: boolean): string | null {
  if (e.metaKey) return null;
  const mod = modifier(e);
  const cursor = CURSOR[e.key];
  if (cursor) {
    if (mod > 1) return `\x1b[1;${String(mod)}${cursor}`;
    return (appCursor ? '\x1bO' : '\x1b[') + cursor;
  }
  const tilde = TILDE[e.key];
  if (tilde !== undefined) return `\x1b[${String(tilde)}${mod > 1 ? `;${String(mod)}` : ''}~`;
  const ss3 = SS3[e.key];
  if (ss3) return mod > 1 ? `\x1b[1;${String(mod)}${ss3}` : `\x1bO${ss3}`;
  switch (e.key) {
    case 'Enter':
      return e.altKey ? '\x1b\r' : '\r';
    case 'Backspace':
      if (e.ctrlKey) return '\x08';
      return e.altKey ? '\x1b\x7f' : '\x7f';
    case 'Tab':
      return e.shiftKey ? '\x1b[Z' : '\t';
    case 'Escape':
      return '\x1b';
  }
  if (e.key.length !== 1) return null; // Shift, Dead, Process, Unidentified…
  if (e.ctrlKey && !e.altKey) {
    const c = e.key.toLowerCase();
    if (c >= 'a' && c <= 'z') return String.fromCharCode(c.charCodeAt(0) - 96);
    const special: Record<string, string> = { ' ': '\x00', '@': '\x00', '2': '\x00', '[': '\x1b', '3': '\x1b', '\\': '\x1c', '4': '\x1c', ']': '\x1d', '5': '\x1d', '^': '\x1e', '6': '\x1e', '_': '\x1f', '-': '\x1f', '7': '\x1f', '/': '\x1f', '8': '\x7f' };
    return special[e.key] ?? null;
  }
  if (e.altKey && !e.ctrlKey) return '\x1b' + e.key;
  return null;
}

/**
 * What a paste sends: line breaks become carriage returns, as typed, and
 * in bracketed paste mode the text is framed so that the shell does not
 * run it line by line. Escape characters are dropped there, so a pasted
 * text cannot end the frame early.
 */
export function pasteBytes(text: string, bracketed: boolean): string {
  const lines = text.replace(/\r\n?|\n/g, '\r');
  if (!bracketed) return lines;
  return '\x1b[200~' + lines.replaceAll('\x1b', '') + '\x1b[201~';
}

/** Messages of the refusals the gateway or the control plane can give. */
const REFUSALS: Record<string, Key> = {
  ACCESS_DENIED: 'term.err.denied',
  ASSET_FROZEN: 'term.err.assetFrozen',
  TARGET_NOT_FOUND: 'term.err.notFound',
  NOT_FOUND: 'term.err.notFound',
  NO_SECRET: 'term.err.noSecret',
  UNAUTHENTICATED: 'term.err.ticket',
  MFA_ENROLL_REQUIRED: 'term.err.mfa',
  TARGET_UNAVAILABLE: 'term.err.target',
  HOST_KEY_MISMATCH: 'term.err.hostKey',
  CERTIFICATE_MISMATCH: 'term.err.rdpCert',
  RECORDING_UNAVAILABLE: 'term.err.recording',
  CONNECTION_LOST: 'term.err.lost',
};

export function refusalKey(code: string): Key {
  return REFUSALS[code] ?? 'term.err.unavailable';
}

const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;
const MAX_COLS = 400;
const MAX_ROWS = 200;
// Line height of .term rows, in pixels (app.css).
const ROW_PX = 17;

/**
 * The size that fits the content area of the screen element (its client
 * size less its padding), from the width of one character: no cell is
 * clipped.
 */
export function fit(el: HTMLElement | null, probe: HTMLElement | null): { cols: number; rows: number } {
  let w = el?.clientWidth ?? 0;
  let h = el?.clientHeight ?? 0;
  if (el) {
    const cs = getComputedStyle(el);
    w -= (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0);
    h -= (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
  }
  const cw = probe?.getBoundingClientRect().width ?? 0;
  if (w <= 0 || h <= 0 || !cw) return { cols: DEFAULT_COLS, rows: DEFAULT_ROWS };
  return {
    cols: Math.max(20, Math.min(MAX_COLS, Math.floor(w / cw))),
    rows: Math.max(5, Math.min(MAX_ROWS, Math.floor(h / ROW_PX))),
  };
}
