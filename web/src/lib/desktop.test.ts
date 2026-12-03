// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { desktopSize, fitScale, instruction, isDesktopProtocol } from './desktop';

describe('desktop', () => {
  it('encodes instructions with lengths in characters', () => {
    expect(instruction('key', 65307, 1)).toBe('3.key,5.65307,1.1;');
    expect(instruction('clipboard', 0, 'text/plain')).toBe('9.clipboard,1.0,10.text/plain;');
    expect(instruction('blob', 1, 'é😀')).toBe('4.blob,1.1,2.é😀;');
    expect(instruction('nop')).toBe('3.nop;');
  });
  it('fits and sizes the desktop', () => {
    expect(fitScale(1920, 1080, 960, 1080)).toBe(0.5);
    expect(fitScale(800, 600, 1920, 1080)).toBe(1);
    expect(fitScale(0, 0, 100, 100)).toBe(1);
    expect(desktopSize(1279.6, 20)).toEqual({ width: 1279, height: 64 });
    expect(desktopSize(10000, 700)).toEqual({ width: 8192, height: 700 });
  });
  it('names desktop protocols', () => {
    expect(isDesktopProtocol('rdp')).toBe(true);
    expect(isDesktopProtocol('ssh')).toBe(false);
    expect(isDesktopProtocol(null)).toBe(false);
  });
});
