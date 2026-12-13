// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { webAddress } from './web';

describe('webAddress', () => {
  it('leaves the default port out', () => {
    expect(webAddress({ address: 'pve.example.com', protocols: [{ name: 'web', port: 443 }], web: { scheme: 'https', path: '/', login_mode: 'form' } })).toBe('https://pve.example.com/');
  });
  it('keeps another port and the path', () => {
    expect(webAddress({ address: '10.0.0.5', protocols: [{ name: 'web', port: 8006 }], web: { scheme: 'https', path: '/#v1', login_mode: 'basic' } })).toBe('https://10.0.0.5:8006/#v1');
  });
  it('brackets an IPv6 address and falls back to https', () => {
    expect(webAddress({ address: 'fd00::1', protocols: [] })).toBe('https://[fd00::1]/');
  });
  it('uses port 80 for plain http', () => {
    expect(webAddress({ address: 'nas', protocols: [{ name: 'web', port: 80 }], web: { scheme: 'http', path: '/admin', login_mode: 'none' } })).toBe('http://nas/admin');
  });
});
