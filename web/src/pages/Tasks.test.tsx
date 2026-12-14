// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';
import { everyText } from '../lib/tasks';

const at = '2026-12-14T09:00:00.000Z';

function server(permissions: string[]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/system/tasks', () => ({
      status: 200,
      body: {
        items: [
          { name: 'lost_connections', every_seconds: 60, ran: true, late: false, last_started_at: at, last_ended_at: at, last_outcome: 'ok', last_count: 2, runs: 40, failures: 0 },
          {
            name: 'directory_sync', every_seconds: 60, ran: true, late: false, last_started_at: at, last_ended_at: at, last_outcome: 'failed', last_count: 0,
            last_error: '1 of 1 directories due did not synchronize: see their runs', last_failure_at: at, runs: 12, failures: 3,
          },
          { name: 'update_check', every_seconds: 43200, ran: true, late: true, last_started_at: at, last_ended_at: at, last_outcome: 'ok', last_count: 0, runs: 1, failures: 0 },
          { name: 'audit_checkpoints', every_seconds: 60, ran: false, late: false, runs: 0, failures: 0 },
        ],
      },
    })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('background tasks (ADR-0128)', () => {
  it('lists each task with its state, last run and last error', async () => {
    server(['installation:organizations:read', 'installation:operations:read']);
    renderApp('/admin/tasks');
    const lost = (await screen.findByText('Connexions perdues')).closest('tr');
    expect(lost).not.toBeNull();
    expect(within(lost as HTMLElement).getByText('OK')).toBeInTheDocument();
    expect(within(lost as HTMLElement).getByText('chaque minute')).toBeInTheDocument();
    const dir = screen.getByText('Synchronisation des annuaires').closest('tr') as HTMLElement;
    expect(within(dir).getByText('Échec')).toBeInTheDocument();
    expect(within(dir).getByText(/did not synchronize/)).toBeInTheDocument();
    expect(within(dir).getByText(/3 échecs/)).toBeInTheDocument();
    const upd = screen.getByText('Recherche de mise à jour').closest('tr') as HTMLElement;
    expect(within(upd).getByText('En retard')).toBeInTheDocument();
    expect(within(upd).getByText('toutes les 12 h')).toBeInTheDocument();
    const cp = screen.getByText('Points de contrôle de l’audit').closest('tr') as HTMLElement;
    expect(within(cp).getByText('Jamais exécutée')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /tâches/i })).toBeInTheDocument();
  });

  it('is not in the menu without the permission', async () => {
    server(['installation:organizations:read']);
    renderApp('/admin/organizations');
    await screen.findAllByText(/organisations/i);
    expect(screen.queryByRole('link', { name: /tâches/i })).toBeNull();
  });
});

describe('everyText', () => {
  it('says how often', () => {
    const t = (k: string, v?: Record<string, string | number>) => `${k}${v ? `:${String(v.n)}` : ''}`;
    expect(everyText(30, t)).toBe('tasks.every.seconds:30');
    expect(everyText(86400, t)).toBe('tasks.every.day');
    expect(everyText(172800, t)).toBe('tasks.every.days:2');
  });
});
