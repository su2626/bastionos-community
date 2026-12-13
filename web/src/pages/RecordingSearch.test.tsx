// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { capIdle, cappedPosition, parseCast } from '../lib/recordings';
import { highlight, offsetClock } from '../lib/recordingSearch';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const CONN = '0193a9b0-0000-7000-8000-0000000c0000';
const session = {
  connection_id: CONN,
  user_id: '0193a9b0-0000-7000-8000-000000000102',
  username: 'bob',
  user_display_name: 'Bob Durand',
  asset_name: 'db-01',
  asset_address: '10.0.0.2',
  account_username: 'root',
  protocol: 'ssh',
  authorized_at: '2026-12-12T09:59:58Z',
  started_at: '2026-12-12T10:00:00Z',
  hits: 23,
  items: [
    { kind: 'command', channel: 1, at: '2026-12-12T10:00:02.500Z', offset_ms: 2500, text: 'rm -rf /var/tmp/cache' },
    { kind: 'output', channel: 1, at: '2026-12-12T10:00:03Z', offset_ms: 3000, text: 'root@db-01:~# RM -rf /var/tmp/cache' },
    { kind: 'command', channel: 2, at: '2026-12-12T10:05:00Z', text: 'select rm -rf from t' },
  ],
};

function server(permissions: string[], search: (c: Call) => { status: number; body: unknown }) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', new RegExp(`^${base}/recording-search`), search),
  ]);
}

const auditor = ['assets:read', 'sessions:read', 'recordings:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('search in recordings', () => {
  it('asks nothing before three characters, then lists the sessions and their hits', async () => {
    const calls = server(auditor, () => ({ status: 200, body: { items: [session], total: 1, total_exact: true, pending: 2 } }));
    const user = userEvent.setup();
    renderApp('/admin/recording-search');
    const box = await screen.findByRole('searchbox', { name: /Texte à chercher/ });
    await user.type(box, 'rm');
    expect(screen.getByText(/Tapez au moins 3 caractères/)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 600));
    expect(calls.some((c) => c.path.includes('/recording-search'))).toBe(false);

    await user.type(box, ' -rf');
    const replay = await screen.findAllByRole('link', { name: 'rejouer à partir d’ici' }, { timeout: 2000 });
    const q = new URL(calls.filter((c) => c.path.includes('/recording-search')).at(-1)?.path ?? '', 'http://x').searchParams;
    expect(q.get('q')).toBe('rm -rf');
    expect(calls.filter((c) => c.path.includes('/recording-search'))).toHaveLength(1);
    expect(replay[0]).toHaveAttribute('href', `/admin/sessions/${CONN}/recordings?channel=1&at=2.500`);
    expect(screen.getByText('Bob Durand')).toBeInTheDocument();
    expect(screen.getByText('23 occurrence(s)')).toBeInTheDocument();
    expect(screen.getByText('et 20 autre(s) dans cette session')).toBeInTheDocument();
    expect(screen.getByText(/2 enregistrement\(s\) pas encore indexé/)).toBeInTheDocument();
    // The hit is highlighted whatever its case.
    const marks = document.querySelectorAll('mark');
    expect([...marks].map((m) => m.textContent)).toEqual(['rm -rf', 'RM -rf', 'rm -rf']);
    // A hit with no recording links to the session's commands.
    const last = screen.getByText('select').closest('li') as HTMLElement;
    expect(within(last).getByRole('link', { name: 'voir les commandes' })).toHaveAttribute('href', `/admin/sessions/${CONN}/commands`);
    expect(screen.getByText('00:03')).toBeInTheDocument();
  });

  it('says when search is turned off', async () => {
    server(auditor, () => ({
      status: 409,
      body: { type: 'about:blank', title: 'off', status: 409, code: 'RECORDING_SEARCH_OFF' },
    }));
    renderApp('/admin/recording-search?q=invoices');
    expect(await screen.findByText(/désactivée sur cette installation/)).toBeInTheDocument();
  });

  it('is in the audit space for those who replay recordings only', async () => {
    server(auditor, () => ({ status: 200, body: { items: [], total: 0, total_exact: true, pending: 0 } }));
    renderApp('/admin/recording-search?q=invoices');
    expect(await screen.findByText('Aucune session ne contient ce texte.')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByRole('link', { name: /recherche/i }).length).toBeGreaterThan(0);
    });
  });
});

describe('helpers', () => {
  it('highlights every occurrence, ignoring case', () => {
    expect(highlight('ab RM -RF rm -rf', 'rm -rf')).toEqual([
      { text: 'ab ', hit: false },
      { text: 'RM -RF', hit: true },
      { text: ' ', hit: false },
      { text: 'rm -rf', hit: true },
    ]);
    expect(highlight('nothing', 'zz')).toEqual([{ text: 'nothing', hit: false }]);
  });

  it('formats offsets', () => {
    expect(offsetClock(2500)).toBe('00:02');
    expect(offsetClock(3_725_000)).toBe('1:02:05');
  });

  it('maps a moment of the recording to the shortened replay', () => {
    const c = parseCast(
      [
        JSON.stringify({ version: 2, width: 80, height: 24 }),
        JSON.stringify([0.5, 'o', 'a']),
        JSON.stringify([600, 'o', 'b']),
        JSON.stringify([601, 'o', 'c']),
        '',
      ].join('\n'),
    );
    const capped = capIdle(c, 2);
    expect(cappedPosition(c, capped, 0)).toBe(0);
    expect(cappedPosition(c, capped, 0.5)).toBe(0.5);
    expect(cappedPosition(c, capped, 600)).toBe(2.5);
    expect(cappedPosition(c, capped, 601)).toBe(3.5);
    expect(cappedPosition(c, capped, 300)).toBe(0.5);
  });
});
