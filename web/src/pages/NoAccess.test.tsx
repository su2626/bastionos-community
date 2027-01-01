// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const asset = (id: string, name: string, active_accounts: number, status = 'active') => ({
  id,
  org_id: ORG.id,
  name,
  address: `${name}.lan`,
  platform: 'linux',
  description: '',
  status,
  protocols: [{ name: 'ssh', port: 22 }],
  tags: [],
  active_accounts,
  created_at: at,
  updated_at: at,
});
const mine = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-web',
      name: 'web-01',
      address: 'web-01.lan',
      platform: 'linux',
      ssh_port: 22,
      accounts: [{ id: 'c-root', username: 'root', protocols: ['ssh'], actions: ['connect'], privileged: true }],
    },
  ],
};

// What the workspace lists: web-01 by SSH, and a desktop by RDP only,
// which is not "without a policy".
const access = {
  total: 2,
  truncated: false,
  platforms: { linux: 1, windows: 1 },
  ssh_gateway: { port: 2222 },
  nodes: [],
  items: [
    { id: 'a-web', name: 'web-01', address: 'web-01.lan', platform: 'linux', tags: [],
      access: [{ protocol: 'ssh', port: 22, accounts: [{ id: 'c-root', username: 'root', credential_type: 'password', actions: ['connect'], privileged: true }] }] },
    { id: 'a-win', name: 'srv-win-rdp', address: '10.20.30.123', platform: 'windows', tags: [],
      access: [{ protocol: 'rdp', port: 3389, accounts: [{ id: 'c-su', username: 'SuTecost', credential_type: 'password', actions: ['connect'], privileged: false }] }] },
  ],
};

function server(permissions: string[]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'classic', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/my-targets`, () => ({ status: 200, body: mine })),
    on('GET', new RegExp(`^${base}/my-access`), () => ({ status: 200, body: access })),
    on('GET', `${base}/assets?limit=500`, () => ({
      status: 200,
      body: { items: [asset('a-web', 'web-01', 1), asset('a-win', 'srv-win-rdp', 1), asset('a-new', 'srv-new', 0), asset('a-app', 'srv-app', 2), asset('a-old', 'srv-old', 1, 'disabled')] },
    })),
    on('GET', `${base}/access-policies?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', /\/nodes/, () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('assets an administrator may not open', () => {
  it('lists them with the reason and opens a policy filled in for the administrator', async () => {
    server(['assets:read', 'policies:read', 'policies:write', 'members:read', 'groups:read']);
    const u = userEvent.setup();
    renderApp('/');
    const list = await screen.findByRole('region', { name: 'Sans accès pour vous' });
    // Folded: what cannot be opened stays out of the way.
    expect(within(list).queryByRole('listitem')).not.toBeInTheDocument();
    await u.click(within(list).getByRole('button', { name: /Sans accès/ }));
    const items = within(list).getAllByRole('listitem');
    expect(items.map((li) => li.textContent)).toEqual([
      expect.stringMatching(/^srv-app.*aucune règle d’accès/),
      expect.stringMatching(/^srv-new.*aucun compte/),
    ]);
    expect(within(list).getByRole('link', { name: /^ajouter un compte/ })).toHaveAttribute('href', '/admin/assets/a-new');

    await u.click(within(list).getByRole('link', { name: /^créer la règle/ }));
    expect(await screen.findByLabelText('nom')).toHaveValue('Accès à srv-app');
  });

  it('is not shown to a user who is not an administrator', async () => {
    const calls = server([]);
    renderApp('/');
    expect(await screen.findByText('web-01')).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Sans accès pour vous' })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith(`${base}/assets`))).toBe(false);
  });

  it('tells an installation administrator who is not a member that they have no access of their own', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'classic', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ]);
    renderApp('/');
    expect(await screen.findByText(/Vous n’êtes pas membre de cette organisation/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
