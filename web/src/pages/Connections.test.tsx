// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { duration } from '../lib/connections';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const started = new Date(Date.now() - 125 * 60_000).toISOString();
const live = {
  id: '0193a9b0-0000-7000-8000-0000000c0001',
  org_id: ORG.id,
  user_id: '0193a9b0-0000-7000-8000-000000000102',
  username: 'bob',
  asset_id: '0193a9b0-0000-7000-8000-00000000b001',
  asset_name: 'prd-web-01',
  account_id: '0193a9b0-0000-7000-8000-00000000d001',
  account_username: 'root',
  protocol: 'ssh',
  gateway: 'spiffe://bastionos/gateway/ssh/gw-0',
  client_address: '192.0.2.10',
  status: 'active',
  reason: '',
  authorized_at: started,
  expires_at: new Date(Date.now() + 6 * 3600_000).toISOString(),
  started_at: started,
  last_seen_at: new Date().toISOString(),
};
const ended = {
  ...live,
  id: '0193a9b0-0000-7000-8000-0000000c0000',
  status: 'closed',
  reason: 'client_disconnected',
  ended_at: new Date(Date.now() - 60 * 60_000).toISOString(),
};

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
  ]);
}

const admin = ['assets:read', 'sessions:read', 'sessions:terminate'];
const auditor = ['assets:read', 'sessions:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('connections', () => {
  it('formats durations', () => {
    const now = new Date('2026-11-18T12:00:00Z');
    expect(duration('2026-11-18T11:59:20Z', now)).toBe('40 s');
    expect(duration('2026-11-18T11:48:00Z', now)).toBe('12 min');
    expect(duration('2026-11-18T09:55:00Z', now)).toBe('2 h 05');
  });

  it('shows open connections, then the history', async () => {
    const calls = server(auditor, [
      on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [live] } })),
      on('GET', `${base}/connections?limit=50`, () => ({ status: 200, body: { items: [live, ended] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    const row = (await screen.findByText('prd-web-01')).closest('tr') as HTMLElement;
    expect(within(row).getByText('active')).toBeInTheDocument();
    expect(within(row).getByText('bob')).toBeInTheDocument();
    expect(within(row).getByText('2 h 05')).toBeInTheDocument();
    // An auditor reads but cannot terminate.
    expect(screen.queryByRole('button', { name: /terminer/ })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Historique' }));
    expect(await screen.findByText('client_disconnected')).toBeInTheDocument();
    expect(screen.getByText('terminée')).toBeInTheDocument();
    expect(calls.some((c) => c.path === `${base}/connections?limit=50`)).toBe(true);
  });

  it('terminates a connection with a reason', async () => {
    let current: Record<string, unknown> = live;
    const calls = server(admin, [
      on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [current] } })),
      on('POST', `${base}/connections/${live.id}/terminate`, (c) => {
        current = {
          ...live,
          termination: { requested_at: new Date().toISOString(), requested_by: sessionInfo().user.id, reason: (c.body as { reason: string }).reason },
        };
        return { status: 202, body: current };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    await user.click(await screen.findByRole('button', { name: 'terminer la connexion de bob sur root@prd-web-01' }));
    const form = screen.getByRole('form', { name: 'terminer la connexion de bob sur root@prd-web-01' });
    const confirm = within(form).getByRole('button', { name: /terminer la connexion/ });
    expect(confirm).toBeDisabled();
    await user.type(within(form).getByLabelText('raison'), '  incident 42 ');
    await user.click(confirm);
    await waitFor(() => {
      expect(screen.queryByRole('form')).not.toBeInTheDocument();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ reason: 'incident 42' });
    expect(await screen.findByText('fin demandée')).toBeInTheDocument();
    expect(screen.getByText('incident 42')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /terminer la connexion de bob/ })).not.toBeInTheDocument();
  });

  it('says when the connection has already ended', async () => {
    server(admin, [
      on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [live] } })),
      on('POST', `${base}/connections/${live.id}/terminate`, () => ({
        status: 409,
        body: { type: 'about:blank', title: 'Ended', status: 409, code: 'CONNECTION_ENDED' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    await user.click(await screen.findByRole('button', { name: /terminer la connexion de bob/ }));
    const form = screen.getByRole('form');
    await user.type(within(form).getByLabelText('raison'), 'incident');
    await user.click(within(form).getByRole('button', { name: /terminer la connexion/ }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('Cette connexion est déjà terminée.');
  });

  it('filters the page shown, and pages through the history without counting the previous page', async () => {
    const eve = { ...live, id: '0193a9b0-0000-7000-8000-0000000c0002', username: 'eve', asset_name: 'prd-db-01' };
    server(auditor, [
      on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [live, eve] } })),
      on('GET', `${base}/connections?limit=50`, () => ({ status: 200, body: { items: [live, eve], next_cursor: 'p2' } })),
      on('GET', `${base}/connections?cursor=p2&limit=50`, () => ({ status: 200, body: { items: [ended] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    await screen.findByText('prd-web-01');
    const filter = screen.getByRole('textbox', { name: 'Filtrer les sessions de cette page' });
    await user.type(filter, 'db');
    expect(screen.queryByText('prd-web-01')).not.toBeInTheDocument();
    expect(screen.getByText('1 session(s)')).toBeInTheDocument();
    await user.clear(filter);
    await user.click(screen.getByRole('button', { name: 'Historique' }));
    await user.click(await screen.findByRole('button', { name: /suivant/ }));
    expect(await screen.findByText('client_disconnected')).toBeInTheDocument();
    expect(screen.getByText('1 session(s)')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /suivant/ })).toBeDisabled();
  });
});
