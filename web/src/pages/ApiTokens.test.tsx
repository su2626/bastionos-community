// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderApp } from '../test/render';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

const PRESETS = {
  presets: [
    { name: 'read_only', permissions: ['organization:read', 'assets:read', 'audit:read'] },
    { name: 'inventory_read', permissions: ['organization:read', 'assets:read', 'accounts:read'] },
  ],
  permissions: ['organization:read', 'assets:read', 'assets:write', 'installation:users:read'],
};

const token = (over: Record<string, unknown>) => ({
  id: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
  user_id: 'u1',
  username: 'alice',
  name: 'cmdb',
  prefix: 'AbCdEf12',
  preset: 'inventory_read',
  permissions: ['organization:read', 'assets:read', 'accounts:read'],
  created_at: '2026-12-16T10:00:00Z',
  expires_at: '2027-03-16T10:00:00Z',
  status: 'active',
  ...over,
});

function server(perms: string[], items: ReturnType<typeof token>[], all: ReturnType<typeof token>[] = []) {
  let mine = items;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', '/api-token-presets', () => ({ status: 200, body: PRESETS })),
    on('GET', '/me/api-tokens', () => ({ status: 200, body: { items: mine } })),
    on('GET', '/api-tokens', () => ({ status: 200, body: { items: all } })),
    on('POST', '/me/api-tokens', (c) => {
      const b = c.body as { name: string; preset: string };
      const t = token({ name: b.name, preset: b.preset });
      mine = [t];
      return { status: 201, body: { token: t, secret: 'bos_AbCdEf12secretsecretsecretsecretsecret' } };
    }),
    on('DELETE', '/me/api-tokens/7c9e6679-7425-40de-944b-e07fc1f90ae7', () => {
      mine = [token({ status: 'revoked', revoked_at: '2026-12-16T11:00:00Z' })];
      return { status: 204 };
    }),
  ]);
}

describe('API tokens in the settings', () => {
  it('creates a ready-made token, shows it once, then revokes it', async () => {
    const calls = server([], []);
    const user = userEvent.setup();
    renderApp('/settings?s=tokens');
    expect(await screen.findByText('aucun jeton')).toBeInTheDocument();
    await user.type(screen.getByLabelText('nom'), 'cmdb');
    await user.click(screen.getByRole('radio', { name: /lire l’inventaire/ }));
    await user.click(screen.getByRole('radio', { name: '30 jours' }));
    await user.click(screen.getByRole('button', { name: 'créer le jeton' }));
    expect(await screen.findByLabelText('jeton')).toHaveTextContent('bos_AbCdEf12secret');
    expect(screen.getByText(/il ne sera plus affiché/)).toBeInTheDocument();
    expect(screen.getByText(/curl -H "Authorization: Bearer bos_AbCdEf12/)).toBeInTheDocument();
    const post = calls.find((c) => c.method === 'POST');
    const body = post?.body as { name: string; preset: string; expires_at: string; permissions?: string[] };
    expect(body.name).toBe('cmdb');
    expect(body.preset).toBe('inventory_read');
    expect(body.permissions).toBeUndefined();
    const days = (Date.parse(body.expires_at) - Date.now()) / 86_400_000;
    expect(Math.round(days)).toBe(30);

    await user.click(screen.getByRole('button', { name: 'c’est copié' }));
    expect(screen.queryByLabelText('jeton')).not.toBeInTheDocument();
    const list = await screen.findByRole('list', { name: 'mes jetons' });
    expect(within(list).getByText('bos_AbCdEf12…')).toBeInTheDocument();
    await user.click(within(list).getByRole('button', { name: 'révoquer' }));
    await user.click(within(list).getByRole('button', { name: 'révoquer « cmdb » ?' }));
    expect(await within(list).findByText('révoqué')).toBeInTheDocument();
    // Those who do not see the users do not see every token.
    expect(screen.queryByText('tous les jetons de l’installation')).not.toBeInTheDocument();
  });

  it('sends the chosen rights of a custom token', async () => {
    const calls = server([], []);
    const user = userEvent.setup();
    renderApp('/settings?s=tokens');
    await user.type(await screen.findByLabelText('nom'), 'script');
    await user.click(screen.getByRole('radio', { name: /droits choisis/ }));
    const create = screen.getByRole('button', { name: 'créer le jeton' });
    expect(create).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: /créer et modifier les assets/ }));
    await user.click(create);
    await screen.findByLabelText('jeton');
    const body = calls.find((c) => c.method === 'POST')?.body as { preset: string; permissions: string[] };
    expect(body.preset).toBe('custom');
    expect(body.permissions).toEqual(['assets:write']);
  });

  it('shows every token of the installation to those who see the users', async () => {
    server(['installation:users:read'], [], [token({ username: 'bob', name: 'siem' })]);
    renderApp('/settings?s=tokens');
    const all = await screen.findByRole('list', { name: 'tous les jetons de l’installation' });
    expect(within(all).getByText(/bob/)).toBeInTheDocument();
    // Seeing is not revoking.
    expect(within(all).queryByRole('button', { name: 'révoquer' })).not.toBeInTheDocument();
  });
});
