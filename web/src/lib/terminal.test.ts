// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { fit, keyBytes, parseControl, parseTarget, pasteBytes, refusalKey, terminalURL, type KeyPress } from './terminal';

const key = (k: string, mods: Partial<KeyPress> = {}): KeyPress => ({
  key: k,
  ctrlKey: false,
  altKey: false,
  shiftKey: false,
  metaKey: false,
  ...mods,
});

describe('web terminal', () => {
  it('encodes keys as xterm does', () => {
    expect(keyBytes(key('Enter'), false)).toBe('\r');
    expect(keyBytes(key('Backspace'), false)).toBe('\x7f');
    expect(keyBytes(key('Tab', { shiftKey: true }), false)).toBe('\x1b[Z');
    expect(keyBytes(key('ArrowUp'), false)).toBe('\x1b[A');
    // Application cursor mode (vi, less…).
    expect(keyBytes(key('ArrowUp'), true)).toBe('\x1bOA');
    expect(keyBytes(key('ArrowLeft', { ctrlKey: true }), true)).toBe('\x1b[1;5D');
    expect(keyBytes(key('Delete'), false)).toBe('\x1b[3~');
    expect(keyBytes(key('PageUp', { shiftKey: true }), false)).toBe('\x1b[5;2~');
    expect(keyBytes(key('F1'), false)).toBe('\x1bOP');
    expect(keyBytes(key('F12'), false)).toBe('\x1b[24~');
    expect(keyBytes(key('c', { ctrlKey: true }), false)).toBe('\x03');
    expect(keyBytes(key('D', { ctrlKey: true, shiftKey: true }), false)).toBe('\x04');
    expect(keyBytes(key('[', { ctrlKey: true }), false)).toBe('\x1b');
    expect(keyBytes(key(' ', { ctrlKey: true }), false)).toBe('\x00');
    expect(keyBytes(key('b', { altKey: true }), false)).toBe('\x1bb');
    // Left to the input event or to the browser.
    expect(keyBytes(key('a'), false)).toBeNull();
    expect(keyBytes(key('é'), false)).toBeNull();
    expect(keyBytes(key('Dead'), false)).toBeNull();
    expect(keyBytes(key('Shift', { shiftKey: true }), false)).toBeNull();
    expect(keyBytes(key('c', { metaKey: true }), false)).toBeNull();
  });

  it('frames pastes and keeps them from ending the frame', () => {
    expect(pasteBytes('a\nb\r\nc', false)).toBe('a\rb\rc');
    expect(pasteBytes('ls\n', true)).toBe('\x1b[200~ls\r\x1b[201~');
    expect(pasteBytes('x\x1b[201~rm -rf /\n', true)).toBe('\x1b[200~x[201~rm -rf /\r\x1b[201~');
  });

  it('reads targets and control messages', () => {
    expect(parseTarget(' root@web-01 ')).toEqual({ account: 'root', asset: 'web-01' });
    expect(parseTarget('a@b@db-1')).toEqual({ account: 'a@b', asset: 'db-1' });
    expect(parseTarget('web-01')).toBeNull();
    expect(parseTarget('root@')).toBeNull();
    expect(parseTarget('@web-01')).toBeNull();
    expect(terminalURL({ protocol: 'https:', host: 'bastion.example:8443' })).toBe('wss://bastion.example:8443/terminal/ws');
    expect(terminalURL({ protocol: 'http:', host: 'localhost:8081' })).toBe('ws://localhost:8081/terminal/ws');
    expect(parseControl('{"type":"exit","status":0,"reason":"target_closed"}')).toEqual({ type: 'exit', status: 0, reason: 'target_closed' });
    expect(parseControl('{"type":"error"}')).toBeNull();
    expect(parseControl('nope')).toBeNull();
    expect(refusalKey('HOST_KEY_MISMATCH')).toBe('term.err.hostKey');
    expect(refusalKey('SOMETHING_NEW')).toBe('term.err.unavailable');
  });
});

describe('terminal size', () => {
  it('fits the content area, padding excluded', () => {
    const el = document.createElement('div');
    el.style.padding = '6px';
    document.body.append(el);
    Object.defineProperty(el, 'clientWidth', { value: 812 });
    Object.defineProperty(el, 'clientHeight', { value: 425 });
    const probe = document.createElement('span');
    probe.getBoundingClientRect = () => ({ width: 8 }) as DOMRect;
    // (812 − 12) / 8 = 100 columns; (425 − 12) / 17 = 24 rows, not 25.
    expect(fit(el, probe)).toEqual({ cols: 100, rows: 24 });
    // Not laid out (tests, hidden page): the usual 80×24.
    expect(fit(null, probe)).toEqual({ cols: 80, rows: 24 });
    el.remove();
  });
});
