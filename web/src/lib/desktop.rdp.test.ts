// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { rdpAddress, rdpFile, rdpFileName } from './desktop';

describe('native RDP files', () => {
  it('writes the address as clients read it', () => {
    expect(rdpAddress('bastion.example', 3389)).toBe('bastion.example');
    expect(rdpAddress('bastion.example', 13389)).toBe('bastion.example:13389');
    expect(rdpAddress('2001:db8::1', 3389)).toBe('[2001:db8::1]');
    expect(rdpAddress('[2001:db8::1]', 4000)).toBe('[2001:db8::1]:4000');
  });

  it('asks for no credentials and redirects only the clipboard and drives', () => {
    const f = rdpFile('abc', 'h', 3389).split('\r\n');
    expect(f).toContain('username:s:abc');
    expect(f).toContain('prompt for credentials:i:0');
    expect(f).toContain('redirectclipboard:i:1');
    expect(f).toContain('redirectdrives:i:1');
    expect(f).toContain('redirectprinters:i:0');
    expect(f.some((l) => l.startsWith('password'))).toBe(false);
  });

  it('opens in full screen, scaled when put back in a window', () => {
    const f = rdpFile('abc', 'h', 3389).split('\r\n');
    expect(f).toContain('screen mode id:i:2');
    expect(f).toContain('smart sizing:i:1');
    expect(f).toContain('dynamic resolution:i:0');
  });

  it('names the file after the asset, safely', () => {
    expect(rdpFileName('srv-win-rdp')).toBe('srv-win-rdp.rdp');
    expect(rdpFileName('../a b/c')).toBe('_a_b_c.rdp');
    expect(rdpFileName('..')).toBe('desktop.rdp');
  });
});
