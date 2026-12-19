// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const activity = {
  days: [
    { day: '2026-11-16', connections: 4, failed: 1 },
    { day: '2026-11-17', connections: 9, failed: 0 },
    { day: '2026-11-18', connections: 3, failed: 0 },
  ],
  top_assets: [
    { asset_id: 'a1', asset_name: 'web-01', connections: 10 },
    { asset_id: 'a2', asset_name: 'db-01', connections: 6 },
  ],
  users: 2,
  open: 1,
};

function server(permissions: string[], noAccount = 0) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'classic', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/inventory/summary`, () => ({
      status: 200,
      body: { assets_active: 12, assets_disabled: 1, assets_without_account: noAccount, accounts_active: 20, accounts_privileged: 3, accounts_without_secret: 0, nodes: 2 },
    })),
    on('GET', /\/connection-activity\?days=7&tz=/, () => ({ status: 200, body: activity })),
    on('GET', /\/connections\?open=true/, () => ({
      status: 200,
      body: {
        items: [
          {
            id: 'c1',
            org_id: ORG.id,
            user_id: 'u1',
            username: 'bob',
            asset_id: 'a1',
            asset_name: 'web-01',
            account_id: 'x1',
            account_username: 'root',
            protocol: 'ssh',
            gateway: 'gw',
            client_address: '',
            status: 'active',
            reason: '',
            actions: ['connect'],
            authorized_at: '2026-11-18T09:00:00Z',
            started_at: '2026-11-18T09:00:00Z',
            expires_at: '2026-11-18T21:00:00Z',
          },
        ],
      },
    })),
    on('GET', /\/assets\?/, () => ({ status: 200, body: { items: [] } })),
    on('GET', '/platforms', () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('classic dashboard', () => {
  it('shows the figures, the connections per day, the sessions online and the most used assets', async () => {
    const calls = server(['assets:read', 'sessions:read']);
    renderApp('/admin');
    expect(await screen.findByRole('heading', { name: 'Tableau de bord' })).toBeInTheDocument();
    expect(await screen.findByRole('img', { name: 'Connexions par jour, 3 jours : 16 au total' })).toBeInTheDocument();
    const today = screen.getByText('Connexions aujourd’hui').closest('.g');
    expect(today).toHaveTextContent('3');
    expect(today).toHaveTextContent('9 hier');
    const live = screen.getByRole('heading', { name: 'Sessions en ligne' }).closest('section');
    expect(await within(live as HTMLElement).findByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/admin/sessions/c1/recordings');
    const top = screen.getByRole('heading', { name: 'Assets les plus utilisés' }).closest('section');
    expect(within(top as HTMLElement).getByText('db-01')).toBeInTheDocument();
    // The browser's time zone sets the day boundaries.
    expect(calls.some((c) => c.path.includes('/connection-activity?days=7&tz='))).toBe(true);
  });

  it('leaves out the activity without sessions:read', async () => {
    const calls = server(['assets:read']);
    renderApp('/admin');
    expect(await screen.findByRole('heading', { name: 'Tableau de bord' })).toBeInTheDocument();
    expect((await screen.findAllByText('L’activité des connexions demande la permission sessions:read.')).length).toBeGreaterThan(0);
    expect(screen.queryByText('Connexions aujourd’hui')).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.includes('connection-activity') || c.path.includes('/connections'))).toBe(false);
  });

  it('lists what needs someone, each leading to its page', async () => {
    server(['assets:read', 'sessions:read'], 2);
    renderApp('/admin');
    const todo = await screen.findByRole('region', { name: 'À traiter' });
    expect(await within(todo).findByRole('link', { name: /1 session\(s\) en cours/ })).toHaveAttribute('href', '/admin/sessions');
    expect(within(todo).getByRole('link', { name: /2 asset\(s\) sans compte/ })).toHaveAttribute('href', '/admin/assets');
    expect(within(todo).queryByText(/sans secret/)).not.toBeInTheDocument();
  });
});
