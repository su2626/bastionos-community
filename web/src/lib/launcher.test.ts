// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { openings, type AccessAccount, type AccessAsset } from './access';
import { inClient, launchURL } from './launcher';

function asset(protocol: string, actions: AccessAccount['actions']): AccessAsset {
  return {
    id: 'a',
    name: 'srv',
    address: '10.0.0.1',
    platform: 'linux',
    tags: [],
    access: [{ protocol, port: 22, accounts: [{ id: 'c', username: 'root', credential_type: 'password', privileged: false, actions }] }],
  };
}

describe('the BastionOS client (ADR-0130)', () => {
  it('recognizes its window', () => {
    expect(inClient('Mozilla/5.0 AppleWebKit/605 BastionOSClient/0.1.0')).toBe(true);
    expect(inClient('Mozilla/5.0 Chrome/140', {})).toBe(false);
    expect(inClient('Mozilla/5.0 Chrome/140', { bastionosClient: true })).toBe(true);
  });
  it('hands the code and the console host in the link', () => {
    expect(launchURL('bastion.example:8443', 'blc_x-y')).toBe('bastionos://launch?bastion=bastion.example%3A8443&code=blc_x-y');
  });
  it('offers the programs of the computer only when asked', () => {
    expect(openings(asset('ssh', ['connect', 'download']), 'c').some((o) => o.launch)).toBe(false);
    const ways = openings(asset('ssh', ['connect', 'download']), 'c', true);
    expect(ways.filter((o) => o.launch).map((o) => o.launch)).toEqual(['ssh', 'sftp']);
    expect(ways[0]?.primary).toBe(true);
    expect(ways.filter((o) => o.launch).every((o) => !o.primary)).toBe(true);
  });
  it('replaces the .rdp file by the RDP client, and opens databases but not Kubernetes', () => {
    const rdp = openings(asset('rdp', ['connect']), 'c', true);
    expect(rdp.some((o) => o.rdpFile)).toBe(false);
    expect(rdp.find((o) => o.launch)?.launch).toBe('rdp');
    expect(openings(asset('postgresql', ['connect']), 'c', true).find((o) => o.launch)?.launch).toBe('database');
    expect(openings(asset('kubernetes', ['connect']), 'c', true).some((o) => o.launch)).toBe(false);
    expect(openings(asset('ssh', ['download']), 'c', true).map((o) => o.launch).filter(Boolean)).toEqual(['sftp']);
  });
});
