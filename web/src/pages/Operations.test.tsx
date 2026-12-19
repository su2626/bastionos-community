// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-21T02:00:00.000Z';

function state() {
  return {
    generated_at: at,
    control_plane: { instance: 'cp-1', version: '1.4.0', status: 'degraded', checks: { database: 'ok', openbao: 'failed' } },
    license: { status: 'active', edition: 'enterprise', seats_used: 12, seats_total: 50 },
    gateways: [{ identity: 'gateway/ssh', open: 7, seen_at: at }],
    audit_destinations: [{ id: 'd-1', name: 'loki-prod', kind: 'loki', status: 'active', backlog: 42, failing_since: at }],
    organizations: Array.from({ length: 60 }, (_, i) => ({
      id: `o-${String(i)}`,
      slug: `org-${String(i).padStart(2, '0')}`,
      name: `Org ${String(i)}`,
      status: 'active',
      connectors: i === 3 ? [{ id: 'k-1', name: 'lyon', status: 'active', seen_at: '2026-11-21T01:00:00.000Z' }] : [],
      relays: [],
      directories: i === 3 ? [{ id: 'y-1', name: 'ad', status: 'active', last_run_at: at, last_success_at: '2026-11-20T02:00:00.000Z' }] : [],
      freezes: 0,
    })),
  };
}

function drill(over: Record<string, unknown> = {}) {
  return {
    id: 'dr-1',
    scenario: 'gateway_loss',
    objective_seconds: 600,
    status: 'running',
    started_by: { id: 'u-root', name: 'root' },
    started_at: at,
    incidents: [],
    ...over,
  };
}

const incident = {
  id: 'i-1',
  kind: 'connector_unseen',
  severity: 'critical',
  status: 'open',
  subject: 'lyon',
  org_slug: 'org-03',
  opened_at: at,
};

function server(perms: string[], configured: boolean, extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'operations-ha', entitled: true, configured }] } })),
    on('GET', '/system/operations/overview', () => ({
      status: 200,
      body: { polled_at: at, state: state(), replicas: [{ instance: 'cp-1', version: '1.4.0', seen_at: at }], open_incidents: 1, critical_incidents: 1 },
    })),
    on('GET', /^\/system\/operations\/incidents/, () => ({ status: 200, body: { items: [incident] } })),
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

describe('operations', () => {
  it('shows the state and the incidents to an auditor, who runs nothing', async () => {
    server(['organization:read', 'installation:operations:read'], true, [
      on('GET', /^\/system\/operations\/drills/, () => ({ status: 200, body: { items: [drill({ status: 'passed', recovery_seconds: 250, sha256: 'a'.repeat(64) })] } })),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/operations');
    expect(await screen.findByText(/^Dernier relevé : 21\/11\/2026/)).toBeInTheDocument();
    expect(screen.getByText(/en échec : openbao/)).toBeInTheDocument();
    expect(screen.getByText('gateway/ssh')).toBeInTheDocument();
    expect(screen.getByText(/en échec depuis le/)).toBeInTheDocument();
    // 400 organizations are shown 50 at a time, and searched.
    expect(screen.getByRole('button', { name: 'afficher plus (10 restantes)' })).toBeInTheDocument();
    await u.type(screen.getByRole('searchbox', { name: 'chercher une organisation' }), 'org-03');
    await waitFor(() => { expect(screen.queryByText('Org 4')).not.toBeInTheDocument(); });
    const row = screen.getByText('Org 3').closest('tr');
    if (!row) throw new Error('no row');
    expect(within(row).getByText('0 / 1')).toBeInTheDocument();
    expect(within(row).getByText('1 en échec sur 1')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'diagnostic' })).not.toBeInTheDocument();

    await u.click(screen.getByRole('tab', { name: 'Incidents' }));
    expect(await screen.findByRole('cell', { name: 'passerelle de site non vue' })).toBeInTheDocument();
    expect(screen.getByText('critique')).toBeInTheDocument();

    await u.click(screen.getByRole('tab', { name: 'Exercices de reprise' }));
    expect(await screen.findByText('réussi')).toBeInTheDocument();
    expect(screen.getByText('4 min 10 s')).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'commencer l’exercice' })).not.toBeInTheDocument();
  });

  it('starts a drill and ends it once the service is back', async () => {
    let running = false;
    const calls = server(['organization:read', 'installation:operations:read', 'installation:operations:manage'], true, [
      on('GET', /^\/system\/operations\/drills/, () => ({ status: 200, body: { items: running ? [drill({ detected_at: at })] : [] } })),
      on('POST', '/system/operations/drills', () => {
        running = true;
        return { status: 201, body: drill() };
      }),
      on('POST', '/system/operations/drills/dr-1/end', () => {
        running = false;
        return { status: 200, body: drill({ status: 'passed' }) };
      }),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/operations');
    expect(await screen.findByRole('link', { name: 'diagnostic' })).toHaveAttribute('href', '/api/v1/system/operations/diagnostics');
    await u.click(screen.getByRole('tab', { name: 'Exercices de reprise' }));
    const form = await screen.findByRole('form', { name: 'commencer l’exercice' });
    await u.selectOptions(within(form).getByLabelText('Scénario'), 'database_failover');
    const objective = within(form).getByLabelText('Objectif de reprise');
    await u.clear(objective);
    await u.type(objective, '0');
    expect(within(form).getByRole('button', { name: 'commencer l’exercice' })).toBeDisabled();
    await u.clear(objective);
    await u.type(objective, '10');
    await u.click(within(form).getByRole('button', { name: 'commencer l’exercice' }));
    expect(posted(calls, '/system/operations/drills')[0]?.body).toEqual({ scenario: 'database_failover', objective_seconds: 600 });

    expect(await screen.findByText(/Panne vue le/)).toBeInTheDocument();
    await u.type(screen.getByRole('textbox', { name: 'note de fin' }), 'revenu');
    await u.click(screen.getByRole('button', { name: 'terminer : service revenu' }));
    expect(posted(calls, '/system/operations/drills/dr-1/end')[0]?.body).toEqual({ recovered: true, note: 'revenu' });
  });

  it('says when the installation does not have the module', async () => {
    server(['organization:read', 'installation:operations:read'], false);
    renderApp('/admin/operations');
    expect(await screen.findByText(/module premium \(Operations & HA\)/)).toBeInTheDocument();
  });
});
