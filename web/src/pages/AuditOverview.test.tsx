// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const zero = { sessions: 0, commands: 0, commands_refused: 0, transfers: 0, access_denied: 0, logins: 0, logins_failed: 0, admin_changes: 0, events: 0 };
const summary = (days: number) => ({
  days: Array.from({ length: days }, (_, i) => ({ ...zero, day: `2026-12-${String(i + 1).padStart(2, '0')}`, sessions: i, commands_refused: i === days - 1 ? 2 : 0 })),
  totals: { ...zero, sessions: 21, commands: 40, commands_refused: 2, transfers: 5, events: 90 },
  top_users: [{ id: 'u-bob', display: 'bob', sessions: 12, commands_refused: 2 }],
});
const refused = {
  hash: `sha256:${'1'.repeat(64)}`,
  envelope: {
    id: 'e-1', schema: 'bastionos.audit.session.command/v1', time: '2026-12-18T09:00:00Z', org_id: ORG.id,
    actor: { type: 'user', id: 'u-bob', display: 'bob' }, outcome: 'failure', data: { command: 'rm -rf /' }, chain: { seq: 1, prev_hash: '' },
  },
};

function server() {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'audit:read'] } })),
    on('GET', /\/audit-summary\?days=/, (c: Call) => ({ status: 200, body: summary(Number(new URL(c.path, 'http://x').searchParams.get('days'))) })),
    on('GET', new RegExp(`^${base}/audit-events`), (c: Call) => ({
      status: 200,
      body: { items: new URL(c.path, 'http://x').searchParams.get('outcome') === 'failure' ? [refused] : [] },
    })),
    on('GET', new RegExp(`^${base}/assets`), () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('audit dashboard', () => {
  it('counts each kind of event over the period, each leading to its list', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/audit-overview');
    const figures = await screen.findByRole('region', { name: 'Sur la période' });
    const row = (await within(figures).findByRole('link', { name: 'Commandes refusées' })).closest('tr') as HTMLElement;
    expect(within(figures).getByRole('link', { name: 'Commandes refusées' })).toHaveAttribute('href', '/admin/audit?category=command&outcome=failure');
    expect(row.querySelector('.ao-total')).toHaveTextContent('2');
    expect(row.querySelector('.ao-total')).toHaveClass('bad');
    expect(within(row).getByRole('img', { name: 'Commandes refusées par jour' }).querySelectorAll('rect')).toHaveLength(7);

    const top = screen.getByRole('region', { name: 'Personnes les plus actives' });
    expect(within(top).getByRole('link', { name: 'bob' })).toHaveAttribute('href', '/admin/audit?actor=u-bob&who=bob');
    expect(await within(screen.getByRole('region', { name: 'Derniers échecs' })).findByText('Commande refusée')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '30 jours' }));
    await waitFor(() => {
      expect(within(row).getByRole('img', { name: 'Commandes refusées par jour' }).querySelectorAll('rect')).toHaveLength(30);
    });
    expect(calls.some((c) => c.path.includes('audit-summary?days=30&tz='))).toBe(true);
  });

  it('opens the journal of one kind, and a link’s actor and outcome', async () => {
    const calls = server();
    renderApp('/admin/audit/transfers');
    expect(await screen.findByRole('heading', { name: 'Transferts de fichiers' })).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'catégorie' })).not.toBeInTheDocument();
    await waitFor(() => {
      expect(calls.some((c) => c.path.includes('/audit-events') && c.path.includes('category=transfer'))).toBe(true);
    });
  });
});
