// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const CONN = '0193a9b0-0000-7000-8000-0000000c0000';
let n = 0;
const record = (command: string, username: string, extra: Record<string, unknown> = {}) => ({
  id: `0193a9b0-0000-7000-8000-0000000e${String(++n).padStart(4, '0')}`,
  connection_id: CONN,
  channel: 1,
  source: 'terminal',
  command,
  redacted: false,
  truncated: false,
  started_at: '2026-11-18T15:26:26Z',
  user_id: '0193a9b0-0000-7000-8000-000000000102',
  username,
  user_display_name: username === 'bob' ? 'Bob Durand' : 'Carol Petit',
  asset_id: '0193a9b0-0000-7000-8000-00000000b001',
  asset_name: 'srv-dck-grafana',
  asset_address: '10.20.30.113',
  account_id: '0193a9b0-0000-7000-8000-00000000d001',
  account_username: 'nimda',
  protocol: 'ssh',
  ...extra,
});
const CAST = '0193a9b0-0000-7000-8000-0000000ca570';
const policy = { id: '0193a9b0-0000-7000-8000-0000000f0001', name: 'pas de reboot', version: 2, action: 'deny' };
const ALL = [
  record('docker compose up -d', 'bob'),
  record('reboot', 'bob', { policy }),
  record('vi .env', 'carol', { typed_by: [{ id: '0193a9b0-0000-7000-8000-000000000103', username: 'dave' }] }),
  record('systemctl restart nginx', 'bob', { broadcast: CAST }),
];

function server(permissions = ['assets:read', 'sessions:read']) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', new RegExp(`^${base}/commands/export`), () => ({ status: 200, raw: 'started_at,command\r\n', type: 'text/csv' })),
    on('GET', new RegExp(`^${base}/commands(\\?|$)`), (c: Call) => {
      const q = new URL(c.path, 'http://x').searchParams;
      const items = ALL.filter(
        (r) =>
          r.command.includes(q.get('q') ?? '') &&
          r.username.includes(q.get('user') ?? '') &&
          (q.get('decision') !== 'denied' || 'policy' in r) &&
          (!q.get('broadcast') || ('broadcast' in r && r.broadcast === q.get('broadcast'))),
      );
      if (q.get('cursor') === 'page2') return { status: 200, body: { items: [record('ls -la /etc', 'bob')], total: 4, total_exact: true } };
      const more = [...q.keys()].every((k) => k === 'limit') ? { next_cursor: 'page2', total: 4 } : { total: items.length };
      return { status: 200, body: { items, total_exact: true, ...more } };
    }),
  ]);
}

const lastQuery = (calls: Call[], path = '/commands?') =>
  new URL(calls.filter((c) => c.path.includes(path)).at(-1)?.path ?? '', 'http://x').searchParams;

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('command history', () => {
  it('lists who ran what and narrows it on the server', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/commands');
    const row = (await screen.findByText('docker compose up -d')).closest('tr');
    if (!row) throw new Error('no row');
    expect(within(row).getByText('Bob Durand')).toBeInTheDocument();
    expect(within(row).getByText('srv-dck-grafana')).toBeInTheDocument();
    expect(within(row).getByText('acceptée')).toBeInTheDocument();
    expect(within(row).getByRole('link', { name: '000c0000' })).toHaveAttribute('href', `/admin/sessions/${CONN}/commands`);
    expect(screen.getByText('refusée')).toHaveAttribute('title', 'Politique « pas de reboot », version 2');
    expect(screen.getByText('+ dave')).toBeInTheDocument();
    expect(screen.getByText('4 commande(s)')).toBeInTheDocument();

    // Typing searches once it pauses.
    await user.type(screen.getByRole('searchbox', { name: 'Chercher dans les commandes' }), 'vi');
    await waitFor(() => { expect(screen.queryByText('reboot')).not.toBeInTheDocument(); });
    expect(lastQuery(calls).get('q')).toBe('vi');
    expect(screen.getByText('1 commande(s)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'effacer les filtres' }));
    expect(await screen.findByText('reboot')).toBeInTheDocument();

    // A decision, then the user of a row.
    await user.click(screen.getByRole('button', { name: 'refusées' }));
    await waitFor(() => { expect(screen.queryByText('vi .env')).not.toBeInTheDocument(); });
    expect(lastQuery(calls).get('decision')).toBe('denied');
    await user.click(screen.getByRole('button', { name: 'toutes' }));
    await user.click(await screen.findByRole('button', { name: 'Carol Petit' }));
    await waitFor(() => { expect(screen.queryByText('reboot')).not.toBeInTheDocument(); });
    expect(lastQuery(calls).get('user')).toBe('carol');
    expect(screen.getByPlaceholderText('nom ou identifiant')).toHaveValue('carol');

    // Nothing matches: said as such.
    await user.type(screen.getByRole('searchbox', { name: 'Chercher dans les commandes' }), 'zzz');
    expect(await screen.findByText('Aucune commande ne correspond à ces filtres.')).toBeInTheDocument();
  });

  it('turns pages, reverses the order and opens the details of a row', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/commands');
    await screen.findByText('reboot');
    const detail = screen.getAllByRole('button', { name: 'Détails de la commande' })[1];
    if (!detail) throw new Error('no detail button');
    await user.click(detail);
    expect(detail).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText(/v2 · refusée/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'enregistrement' })).toHaveAttribute('href', `/admin/sessions/${CONN}/recordings`);

    await user.click(screen.getByRole('button', { name: 'suivante' }));
    expect(await screen.findByText('ls -la /etc')).toBeInTheDocument();
    expect(lastQuery(calls).get('cursor')).toBe('page2');
    expect(screen.getByRole('button', { name: 'suivante' })).toBeDisabled();

    // A new order starts again from the first page.
    await user.click(screen.getByRole('button', { name: /^date/ }));
    await waitFor(() => { expect(lastQuery(calls).get('order')).toBe('asc'); });
    expect(lastQuery(calls).get('cursor')).toBeNull();
  });

  it('reads its filters from the address and exports with them', async () => {
    const calls = server();
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:x');
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    renderApp('/admin/commands?user=bob&decision=denied&from=2026-11-18');
    expect(await screen.findByText('reboot')).toBeInTheDocument();
    expect(screen.queryByText('docker compose up -d')).not.toBeInTheDocument();
    const q = lastQuery(calls);
    expect([q.get('user'), q.get('decision')]).toEqual(['bob', 'denied']);
    expect(q.get('from')).toBe(new Date('2026-11-18T00:00:00').toISOString());

    await user.click(screen.getByRole('button', { name: 'exporter en CSV' }));
    await waitFor(() => { expect(createObjectURL).toHaveBeenCalled(); });
    const e = lastQuery(calls, '/commands/export');
    expect([e.get('user'), e.get('decision'), e.get('limit')]).toEqual(['bob', 'denied', null]);
  });

  it('shows the commands of a broadcast together (ADR-0148)', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/admin/commands');
    await screen.findByText('reboot');
    await user.click(screen.getByRole('button', { name: 'diffusée' }));
    await waitFor(() => { expect(screen.queryByText('reboot')).not.toBeInTheDocument(); });
    expect(lastQuery(calls).get('broadcast')).toBe(CAST);
    expect(screen.getByText('systemctl restart nginx')).toBeInTheDocument();
    expect(screen.getByText(/diffusée 000ca570/)).toBeInTheDocument();
  });

  it('is offered to those who read the connection history only', async () => {
    server(['assets:read', 'audit:read']);
    renderApp('/admin/audit');
    expect(await screen.findByRole('link', { name: /journal/i })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /commandes/ })).not.toBeInTheDocument();
  });
});
