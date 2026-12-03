// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';
import { choose } from '../test/combo';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-19T08:00:00Z';
const zone = (over: Record<string, unknown> = {}) => ({
  id: 'z-dmz',
  org_id: ORG.id,
  name: 'dmz',
  description: '',
  jump_account_id: 'c-tunnel',
  jump_asset_id: 'a-jump',
  jump_asset_name: 'jump-01',
  jump_username: 'tunnel',
  assets: 0,
  created_at: at,
  updated_at: at,
  ...over,
});
const account = (id: string, username: string, assetName: string) => ({
  id,
  org_id: ORG.id,
  asset_id: `a-${assetName}`,
  asset_name: assetName,
  username,
  credential_type: 'password',
  privileged: false,
  description: '',
  has_secret: true,
  secret_from_template: false,
  status: 'active',
  created_at: at,
  updated_at: at,
});

function server(theme: 'amber' | 'classic' = 'amber') {
  let zones: ReturnType<typeof zone>[] = [];
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'assets:write', 'accounts:read'] } })),
    on('GET', /\/zones(\?|$)/, () => ({ status: 200, body: { items: zones } })),
    on('GET', `${base}/zones/z-dmz`, () => ({ status: 200, body: zones[0] ?? zone() })),
    on('POST', `${base}/zones`, () => {
      zones = [zone()];
      return { status: 201, body: zone() };
    }),
    on('DELETE', `${base}/zones/z-dmz`, () => ({ status: 409, body: { type: 'x', title: 'The zone still has assets', status: 409, code: 'ZONE_NOT_EMPTY' } })),
    on('GET', /\/accounts\?/, (c) => {
      const all = [account('c-tunnel', 'tunnel', 'jump-01'), account('c-root', 'root', 'web-01')];
      const q = new URL(c.path, 'http://x').searchParams.get('q');
      return { status: 200, body: { items: q ? all.filter((a) => `${a.username}@${a.asset_name}`.includes(q)) : all } };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('zones', () => {
  it('creates a zone with a jump account found by name, and says why a zone with assets stays', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/zones');
    expect(await screen.findByRole('heading', { name: 'Zones' })).toBeInTheDocument();
    expect(await screen.findByText(/Aucune zone/)).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvelle zone' }));
    const form = screen.getByRole('form', { name: 'Nouvelle zone' });
    await u.type(within(form).getByLabelText('nom'), 'dmz');
    await choose(u, within(form).getByRole('combobox', { name: 'compte de rebond' }), 'jump', 'tunnel@jump-01');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/zones`)?.body).toEqual({ name: 'dmz', jump_account_id: 'c-tunnel' });
    });

    const panel = await screen.findByRole('region', { name: 'dmz' });
    expect(within(panel).getByText('jump-01')).toBeInTheDocument();
    await u.click(within(panel).getByRole('button', { name: 'supprimer' }));
    await u.click(within(panel).getByRole('button', { name: 'supprimer la zone ?' }));
    expect(await within(panel).findByText(/contient encore des assets/)).toBeInTheDocument();
  });

  it('is under resources in the classic layout', async () => {
    server('classic');
    renderApp('/admin/zones');
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'fil d’Ariane' })).toHaveTextContent('Console/Ressources/Zones');
    });
  });
});
