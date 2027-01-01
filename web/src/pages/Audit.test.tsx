// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const BOB = '0193a9b0-0000-7000-8000-000000000202';

function event(seq: number, schema: string, actor: { id?: string; display?: string; type: string }, outcome = 'success') {
  return {
    hash: `sha256:${String(seq).padStart(64, '0')}`,
    envelope: {
      id: `0193a9b0-0000-7000-8000-${String(seq).padStart(12, '0')}`,
      schema,
      time: '2026-11-18T09:00:00Z',
      org_id: ORG.id,
      actor,
      outcome,
      data: {},
      chain: { seq, prev: '' },
    },
  };
}

const login = event(2, 'bastionos.audit.auth.login/v1', { type: 'user', id: BOB, display: 'bob' }, 'failure');
const change = event(1, 'bastionos.audit.admin.change/v1', { type: 'system' });

function server(filteredDelay = 0) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'audit:read'] } })),
    on('GET', new RegExp(`^/orgs/${ORG.id}/audit-events`), (c: Call) => {
      const q = new URL(c.path, 'http://x').searchParams;
      const items = [login, change].filter(
        (e) =>
          (!q.get('category') || e.envelope.schema.startsWith(`bastionos.audit.${q.get('category') ?? ''}.`)) &&
          (!q.get('outcome') || e.envelope.outcome === q.get('outcome')) &&
          (!q.get('actor') || e.envelope.actor.id === q.get('actor')),
      );
      // A first unfiltered page offers a next one.
      const next = [...q.keys()].length === 1 ? { next_cursor: 'page2' } : {};
      return { status: 200, body: { items, ...next }, delay: q.get('category') ? filteredDelay : 0 };
    }),
    on('GET', `/orgs/${ORG.id}/audit-integrity`, () => ({
      status: 200,
      body: { status: 'broken', events: 41, first_seq: 120, checkpoints: 3, unsigned: 0, detail: 'audit chain broken: event 42, signed by a checkpoint, is missing' },
    })),
  ]);
}

const lastAuditQuery = (calls: Call[]) =>
  new URL(calls.filter((c) => c.path.includes('/audit-events')).at(-1)?.path ?? '', 'http://x').searchParams;

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('audit', () => {
  it('verifies the chain on request and shows a break', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/admin/audit');
    await user.click(await screen.findByRole('button', { name: 'Vérifier l’intégrité' }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('✕ chaîne rompue');
    expect(status).toHaveTextContent('41 événements vérifiés');
    expect(status).toHaveTextContent('à partir du n° 120 (les plus anciens supprimés par la rétention)');
    expect(status).toHaveTextContent('event 42, signed by a checkpoint, is missing');
  });

  it('filters by category, outcome, actor and dates on the server', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/audit');
    expect(await screen.findByTitle('bastionos.audit.admin.change/v1')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'connexions' }));
    await waitFor(() => { expect(screen.queryByTitle('bastionos.audit.admin.change/v1')).not.toBeInTheDocument(); });
    expect(lastAuditQuery(calls).get('category')).toBe('auth');

    await user.selectOptions(screen.getByLabelText('résultat'), 'success');
    expect(await screen.findByText('Aucun événement ne correspond à ces filtres.')).toBeInTheDocument();
    expect(lastAuditQuery(calls).get('outcome')).toBe('success');

    await user.click(screen.getByRole('button', { name: 'effacer les filtres' }));
    await user.click(await screen.findByRole('button', { name: 'bob' }));
    expect(await screen.findByRole('button', { name: /acteur : bob/ })).toBeInTheDocument();
    expect(lastAuditQuery(calls).get('actor')).toBe(BOB);
    expect(lastAuditQuery(calls).get('category')).toBeNull();

    await user.type(screen.getByLabelText('du'), '2026-11-17');
    await user.type(screen.getByLabelText('au'), '2026-11-18');
    await waitFor(() => { expect(lastAuditQuery(calls).get('until')).not.toBeNull(); });
    const q = lastAuditQuery(calls);
    const from = new Date(q.get('from') ?? '');
    const until = new Date(q.get('until') ?? '');
    // The end date is inclusive: the bound sent is the next midnight.
    expect(until.getTime() - from.getTime()).toBe(2 * 24 * 3600 * 1000);
    expect(from.getHours()).toBe(0);
  });

  it('starts again from the first page when the filters are cleared', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/audit');
    await user.click(await screen.findByRole('button', { name: /suivant/ }));
    await waitFor(() => { expect(lastAuditQuery(calls).get('cursor')).toBe('page2'); });
    await user.click(screen.getByRole('button', { name: 'connexions' }));
    await waitFor(() => { expect(lastAuditQuery(calls).get('category')).toBe('auth'); });
    expect(lastAuditQuery(calls).get('cursor')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'effacer les filtres' }));
    await waitFor(() => { expect(lastAuditQuery(calls).get('category')).toBeNull(); });
    expect(lastAuditQuery(calls).get('cursor')).toBeNull();
    expect(screen.getByText('page 1', { exact: false })).toBeInTheDocument();
  });

  it('offers no next page until the filtered answer arrives', async () => {
    const calls = server(300);
    const user = userEvent.setup();
    renderApp('/admin/audit');
    const nextButton = await screen.findByRole('button', { name: /suivant/ });
    await waitFor(() => { expect(nextButton).toBeEnabled(); });
    await user.click(screen.getByRole('button', { name: 'connexions' }));
    expect(screen.queryByRole('button', { name: /suivant/ })).not.toBeInTheDocument();
    await waitFor(() => { expect(screen.queryByTitle('bastionos.audit.admin.change/v1')).not.toBeInTheDocument(); });
    expect(calls.some((c) => c.path.includes('category=auth') && c.path.includes('cursor'))).toBe(false);
  });

  it('says in words what happened, and what it was about', async () => {
    const cmd = event(3, 'bastionos.audit.session.command/v1', { type: 'user', id: BOB, display: 'bob' }, 'failure');
    cmd.envelope.data = { command: 'rm -rf /var/log', channel: 1 };
    const pol = event(4, 'bastionos.audit.admin.change/v1', { type: 'user', id: BOB, display: 'bob' });
    pol.envelope.data = { resource: 'access_policy', action: 'update', resource_id: 'p-1', fields: ['schedule'] };
    const copied = event(5, 'bastionos.audit.transfer.file/v1', { type: 'user', id: BOB, display: 'bob' });
    copied.envelope.data = { operation: 'upload', path: '/srv/app.yml', copy_id: 'c-1', copy_asset: 'web-02', copy_path: '/etc/app.yml' };
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'audit:read', 'policies:read'] } })),
      on('GET', new RegExp(`^/orgs/${ORG.id}/access-policies`), () => ({ status: 200, body: { items: [{ id: 'p-1', name: 'web-prod', effect: 'allow' }] } })),
      on('GET', new RegExp(`^/orgs/${ORG.id}/assets`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^/orgs/${ORG.id}/audit-events`), () => ({ status: 200, body: { items: [cmd, pol, copied] } })),
    ]);
    renderApp('/admin/audit');
    const refused = await screen.findByText('Commande refusée');
    expect(refused).toHaveAttribute('title', 'bastionos.audit.session.command/v1');
    expect(refused.closest('tr')).toHaveTextContent('rm -rf /var/log');
    const change = screen.getByText('Règle d’accès : modification');
    expect(await screen.findByText('web-prod · schedule')).toBeInTheDocument();
    expect(change.closest('tr')).toHaveTextContent('web-prod · schedule');
    expect(screen.getByText('/srv/app.yml ← web-02:/etc/app.yml')).toBeInTheDocument();
  });
});
