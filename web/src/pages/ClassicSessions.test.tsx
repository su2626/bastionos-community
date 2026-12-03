// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const started = new Date(Date.now() - 18 * 60_000).toISOString();
const conn = (id: string, username: string, asset: string, over: Record<string, unknown> = {}) => ({
  id,
  org_id: ORG.id,
  user_id: `u-${id}`,
  username,
  asset_id: `a-${id}`,
  asset_name: asset,
  account_id: `x-${id}`,
  account_username: 'root',
  protocol: 'ssh',
  gateway: 'gw',
  client_address: '192.0.2.10',
  status: 'active',
  reason: '',
  actions: ['connect'],
  authorized_at: started,
  expires_at: new Date(Date.now() + 3600_000).toISOString(),
  started_at: started,
  ...over,
});
const bob = conn('c1', 'bob', 'prd-web-01');
const eve = conn('c2', 'eve', 'prd-db-01');
const old = conn('c0', 'carol', 'rec-app-01', { status: 'closed', reason: 'client_disconnected', ended_at: started });

function server(permissions: string[]) {
  let ended = false;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'classic', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', /\/connection-activity\?days=1/, () => ({ status: 200, body: { days: [], top_assets: [], users: 2, open: 2 } })),
    on('GET', `${base}/connections?open=true&limit=50`, () => ({
      status: 200,
      body: { items: ended ? [eve] : [bob, eve] },
    })),
    on('POST', `${base}/connections/c1/terminate`, () => {
      ended = true;
      return { status: 200, body: { ...bob, termination: { requested_at: new Date().toISOString(), requested_by: 'u0', reason: 'incident' } } };
    }),
    on('GET', `${base}/connections?limit=50`, () => ({ status: 200, body: { items: [bob, eve], next_cursor: 'p2' } })),
    on('GET', `${base}/connections?cursor=p2&limit=50`, () => ({ status: 200, body: { items: [old] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('classic sessions', () => {
  it('lists the sessions online, filters them and terminates one with a reason', async () => {
    const calls = server(['assets:read', 'sessions:read', 'sessions:terminate']);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    expect(await screen.findByRole('heading', { name: 'Sessions' })).toBeInTheDocument();
    expect(await screen.findByText('2 en ligne')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'En ligne (2)' })).toHaveAttribute('aria-pressed', 'true');
    const row = (await screen.findByRole('link', { name: 'prd-web-01' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('bob')).toBeInTheDocument();
    expect(within(row).getByText('18 min')).toBeInTheDocument();

    await user.type(screen.getByRole('textbox', { name: 'Filtrer les sessions de cette page' }), 'db');
    expect(screen.queryByRole('link', { name: 'prd-web-01' })).not.toBeInTheDocument();
    expect(screen.getByText('1 session(s)')).toBeInTheDocument();
    await user.clear(screen.getByRole('textbox', { name: 'Filtrer les sessions de cette page' }));

    await user.click(screen.getByRole('button', { name: 'terminer la connexion de bob sur root@prd-web-01' }));
    await user.type(screen.getByLabelText('raison'), 'incident');
    await user.click(screen.getByRole('button', { name: /terminer la connexion ↵/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/connections/c1/terminate'))).toBe(true);
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ reason: 'incident' });
  });

  it('pages through the history', async () => {
    server(['assets:read', 'sessions:read']);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    await screen.findByRole('link', { name: 'prd-web-01' });
    // An auditor reads but cannot terminate.
    expect(screen.queryByRole('button', { name: /terminer/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Historique' }));
    await user.click(await screen.findByRole('button', { name: 'Page suivante' }));
    expect(await screen.findByText('client_disconnected')).toBeInTheDocument();
    expect(screen.getByText('Page 2')).toBeInTheDocument();
    // The count is the page shown, never the previous one's while loading.
    expect(screen.getByText('1 session(s)')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Page suivante' })).toBeDisabled();
  });
});
