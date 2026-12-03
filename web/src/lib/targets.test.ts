// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { accountsFor, clientCommand, protocolOf, shellWord } from './targets';
import type { MyTargetAsset } from './targets';

describe('SSH client command', () => {
  const login = { user: 'alice', account: 'root', asset: 'web-01', org: 'acme' };

  it('names the organization and the gateway port', () => {
    expect(clientCommand(login, { port: 2222 }, 'bastion.local')).toBe("ssh -p 2222 'alice#root@web-01#acme'@bastion.local");
    expect(clientCommand(login, { host: 'ssh.example.com', port: 22 }, 'bastion.local')).toBe("ssh 'alice#root@web-01#acme'@ssh.example.com");
  });

  it('quotes names a shell would read', () => {
    const cmd = clientCommand({ ...login, account: '$(id)', asset: "o'brien`x`" }, { port: 22 }, 'h');
    expect(cmd).toBe(`ssh 'alice#$(id)@o'\\''brien\`x\`#acme'@h`);
    expect(shellWord('plain-host.example')).toBe('plain-host.example');
    expect(shellWord('[::1]')).toBe("'[::1]'");
  });
});

describe('database protocols', () => {
  const acc = (id: string) => ({ id, username: id, credential_type: 'password', privileged: false, actions: ['connect'] });
  // The server lists protocols in alphabetical order: MySQL before PostgreSQL.
  const asset = {
    id: 'a', name: 'db', address: '10.0.0.5', platform: 'postgresql', tags: [], accounts: [],
    access: [
      { protocol: 'mysql', port: 3306, accounts: [acc('c-my'), acc('c-both')] },
      { protocol: 'postgresql', port: 5432, accounts: [acc('c-pg'), acc('c-both')] },
    ],
  } as unknown as MyTargetAsset;

  it('opens the workbench on the protocol the ticket service prefers', () => {
    expect(protocolOf(asset, 'sql')).toBe('postgresql');
    expect(protocolOf(asset, 'native')).toBe('postgresql');
  });

  it('offers the accounts of every database protocol, each once', () => {
    expect(accountsFor(asset, 'sql').map((c) => c.id)).toEqual(['c-pg', 'c-both', 'c-my']);
  });
});
