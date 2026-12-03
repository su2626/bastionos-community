// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-21T09:00:00.000Z';

function finding(over: Record<string, unknown> = {}) {
  return {
    id: 'f-1',
    rule: 'sign_in_spray',
    severity: 'high',
    status: 'open',
    source_ip: '192.0.2.66',
    detail: { failures: 20, names: 20, window_minutes: 10 },
    occurrences: 1,
    first_seen: at,
    last_seen: at,
    updated_at: at,
    ...over,
  };
}

function server(perms: string[], configured: boolean, extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'security-intelligence', entitled: true, configured }] } })),
    on('GET', `${base}/security/summary`, () => ({
      status: 200,
      body: { open: { high: 1, medium: 0, low: 2 }, acknowledged: 0, rules: { sign_in_spray: 1, secret_missing: 2 }, read_at: at, scanned_at: at },
    })),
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

describe('security', () => {
  it('shows the findings to a reader, filtered on the server, and closes nothing', async () => {
    const calls = server(['organization:read', 'security:read'], true, [
      on('GET', new RegExp(`^${base}/security/findings`), () => ({ status: 200, body: { items: [finding()] } })),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/security');
    expect(await screen.findByText(/^Activité relue le 21\/11\/2026/)).toBeInTheDocument();
    const row = (await screen.findByRole('button', { name: 'essais sur de nombreux noms' })).closest('tr');
    if (!row) throw new Error('no row');
    expect(within(row).getByText('192.0.2.66')).toBeInTheDocument();
    expect(within(row).getByText('élevée')).toBeInTheDocument();

    await u.selectOptions(screen.getByLabelText('gravité'), 'high');
    await u.selectOptions(screen.getByLabelText('règle'), 'sign_in_spray');
    const last = calls.filter((c) => c.method === 'GET' && c.path.startsWith(`${base}/security/findings`)).at(-1);
    expect(last?.path).toContain('severity=high');
    expect(last?.path).toContain('rule=sign_in_spray');

    await u.click(screen.getByRole('button', { name: 'essais sur de nombreux noms' }));
    expect(await screen.findByText('20 échecs depuis cette adresse en 10 minutes, sur 20 noms différents.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'résoudre' })).not.toBeInTheDocument();
  });

  it('acknowledges then resolves a finding with a note', async () => {
    let status = 'open';
    const calls = server(['organization:read', 'security:read', 'security:manage'], true, [
      on('GET', new RegExp(`^${base}/security/findings`), () => ({ status: 200, body: { items: [finding({ status })] } })),
      on('POST', `${base}/security/findings/f-1/status`, (c) => {
        status = (c.body as { status: string }).status;
        return { status: 200, body: finding({ status }) };
      }),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/security');
    await u.click(await screen.findByRole('button', { name: 'essais sur de nombreux noms' }));
    await u.type(screen.getByRole('textbox', { name: 'note (facultative)' }), 'scan interne');
    await u.click(screen.getByRole('button', { name: 'prendre en compte' }));
    expect(posted(calls, `${base}/security/findings/f-1/status`)[0]?.body).toEqual({ status: 'acknowledged', note: 'scan interne' });
    await u.click(await screen.findByRole('button', { name: 'résoudre' }));
    expect(posted(calls, `${base}/security/findings/f-1/status`)[1]?.body).toEqual({ status: 'resolved' });
  });

  it('says when the installation does not have the module', async () => {
    server(['organization:read', 'security:read'], false);
    renderApp('/admin/security');
    expect(await screen.findByText(/module premium \(Security Intelligence\)/)).toBeInTheDocument();
  });
});
