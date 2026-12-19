// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-21T02:00:00.000Z';

function schedule(over: Record<string, unknown> = {}) {
  return {
    id: 's-1',
    org_id: ORG.id,
    name: 'Serveurs web',
    description: '',
    status: 'active',
    targets: { all: true },
    interval_days: 30,
    window: { start_hour: 1, hours: 4 },
    password_length: 24,
    owner: { id: 'u-alice', name: 'alice' },
    created_at: at,
    updated_at: at,
    scanned_at: at,
    ...over,
  };
}

const run = (status: string, reason = '') => ({
  id: `run-${status}`,
  org_id: ORG.id,
  schedule_id: 's-1',
  schedule_name: 'Serveurs web',
  account_id: 'acc-1',
  asset_name: 'web-01',
  username: 'root',
  owner_id: 'u-alice',
  status,
  ...(reason ? { reason } : {}),
  created_at: at,
});

function server(perms: string[], entitled: boolean, extra: Parameters<typeof fakeServer>[0] = [], configured = true) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'secrets-autopilot', entitled, configured }] } })),
    on('GET', new RegExp(`^${base}/(nodes|assets|members|groups)`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('rotation schedules', () => {
  it('creates a nightly schedule over every account', async () => {
    const calls = server(['secrets:write', 'accounts:read', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/rotation-schedules`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/rotation-runs`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/rotation-schedules`, (c) => ({ status: 201, body: { ...schedule(), ...(c.body as object) } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/rotation-schedules');
    expect(await screen.findByText('Aucune planification.')).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: /rotations/i }).length).toBeGreaterThan(0);
    await user.click(screen.getByRole('button', { name: '+ nouvelle planification' }));
    const form = screen.getByRole('form', { name: 'nouvelle planification' });
    await user.type(within(form).getByLabelText('nom'), 'Serveurs web');
    const create = within(form).getByRole('button', { name: 'créer ↵' });
    // Without a scope, nothing is sent.
    expect(create).toBeDisabled();
    await user.click(within(form).getByLabelText('tous les comptes de l’organisation'));
    const interval = within(form).getByLabelText('tous les (jours)');
    await user.clear(interval);
    await user.type(interval, '30');
    await user.click(within(form).getByLabelText('à toute heure'));
    // At least one kind of account; keys too.
    await user.click(within(form).getByLabelText('comptes à mot de passe'));
    expect(create).toBeDisabled();
    expect(within(form).getByRole('alert')).toHaveTextContent('Cochez au moins un type de compte.');
    await user.click(within(form).getByLabelText('comptes à mot de passe'));
    await user.click(within(form).getByLabelText(/comptes à clé SSH/));
    // Every system by default; at least one.
    for (const name of ['Linux / Unix', 'Windows', 'Bases de données']) await user.click(within(form).getByLabelText(name));
    expect(create).toBeDisabled();
    expect(within(form).getByRole('alert')).toHaveTextContent('Cochez au moins un système.');
    await user.click(within(form).getByLabelText('Linux / Unix'));
    await user.click(within(form).getByLabelText('Bases de données'));
    await user.click(create);
    await waitFor(() => { expect(posted(calls, `${base}/rotation-schedules`)).toHaveLength(1); });
    expect(posted(calls, `${base}/rotation-schedules`)[0]?.body).toEqual({
      name: 'Serveurs web',
      description: '',
      status: 'active',
      targets: { all: true },
      interval_days: 30,
      window: { start_hour: 1, hours: 4 },
      password_length: 24,
      credential_types: ['password', 'ssh_key'],
      systems: ['unix', 'database'],
    });
  });

  it('shows a schedule’s accounts and runs, and runs it now', async () => {
    const calls = server(['secrets:write', 'accounts:read'], true, [
      on('GET', new RegExp(`^${base}/rotation-schedules\\?`), () => ({ status: 200, body: { items: [schedule()] } })),
      on('GET', new RegExp(`^${base}/rotation-schedules/s-1/accounts`), () => ({
        status: 200,
        body: { items: [{ account_id: 'acc-1', asset_name: 'web-01', username: 'root', next_due_at: at, open_run_id: 'run-x' }] },
      })),
      on('GET', new RegExp(`^${base}/rotation-runs`), (c) => ({
        status: 200,
        body: { items: c.path.includes('status=refused') ? [run('refused', 'outside_time_window')] : [run('succeeded'), run('refused', 'outside_time_window')] },
      })),
      on('POST', `${base}/rotation-schedules/s-1/run`, () => ({ status: 200, body: schedule() })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/rotation-schedules');
    expect(await screen.findByText(/tous les 30 j · 01:00–05:00 UTC/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Serveurs web' }));
    const detail = screen.getByRole('region', { name: 'Serveurs web' });
    expect(await within(detail).findByText('en cours')).toBeInTheDocument();
    expect(within(detail).getAllByText('outside_time_window').length).toBe(1);
    await user.click(within(detail).getByRole('button', { name: 'lancer maintenant' }));
    await waitFor(() => { expect(posted(calls, `${base}/rotation-schedules/s-1/run`)).toHaveLength(1); });
    expect(await within(detail).findByText(/Tous les comptes sont dus/)).toBeInTheDocument();
    // The runs of every schedule, filtered by status on the server.
    await user.selectOptions(screen.getByLabelText('état', { selector: 'select' }), 'refusée');
    await waitFor(() => { expect(calls.some((c) => c.path.startsWith(`${base}/rotation-runs?status=refused`))).toBe(true); });
  });

  it('stays readable when the license no longer entitles the module', async () => {
    const calls = server(['secrets:write', 'accounts:read'], false, [
      on('DELETE', `${base}/rotation-schedules/s-1`, () => ({ status: 204 })),
      on('GET', new RegExp(`^${base}/rotation-schedules\\?`), () => ({ status: 200, body: { items: [schedule()] } })),
      on('GET', new RegExp(`^${base}/rotation-schedules/s-1/accounts`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/rotation-runs`), () => ({ status: 200, body: { items: [] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/rotation-schedules');
    expect(await screen.findByText(/n’inclut plus Secrets Autopilot/)).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Serveurs web' }));
    expect(screen.queryByRole('button', { name: '+ nouvelle planification' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'lancer maintenant' })).toBeNull();
    // Deleting stays possible: it starts nothing.
    await user.click(screen.getByRole('button', { name: 'supprimer' }));
    await user.click(screen.getByRole('button', { name: 'confirmer la suppression' }));
    await waitFor(() => { expect(calls.some((c) => c.method === 'DELETE' && c.path === `${base}/rotation-schedules/s-1`)).toBe(true); });
  });

  it('is absent when the installation does not reach the module', async () => {
    server(['secrets:write', 'accounts:read'], false, [], false);
    renderApp('/admin/rotation-schedules');
    expect(await screen.findByText(/module premium \(Secrets Autopilot\)/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^rotations/i })).toBeNull();
  });
});
