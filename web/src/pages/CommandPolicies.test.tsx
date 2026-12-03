// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { splitPatterns } from '../lib/commandPolicies';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const ts = '2026-11-18T10:00:00Z';
const ops = { id: '0193a9b0-0000-7000-8000-00000000e001', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: ts, updated_at: ts };
const noRm = {
  id: '0193a9b0-0000-7000-8000-00000000f101',
  org_id: ORG.id,
  name: 'No rm -rf /',
  description: 'everywhere',
  status: 'active',
  priority: 100,
  action: 'deny',
  match: 'regex',
  patterns: ['^rm\\s+-rf\\s+/'],
  ignore_case: true,
  protocols: [],
  subjects: { users: [], groups: [] },
  everyone: true,
  targets: { nodes: [], assets: [], accounts: [] },
  version: 3,
  created_at: ts,
  updated_at: ts,
};
const opsSudo = {
  ...noRm,
  id: '0193a9b0-0000-7000-8000-00000000f102',
  name: 'Ops sudo',
  description: '',
  priority: 10,
  action: 'alert',
  match: 'contains',
  patterns: ['sudo'],
  protocols: ['ssh'],
  subjects: { users: [], groups: [ops.id] },
  everyone: false,
  version: 1,
};

function server(permissions: string[], policies: unknown[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/command-policies?limit=200`, () => ({ status: 200, body: { items: policies } })),
    on('GET', `${base}/command-policies?limit=200&q=sudo`, () => ({ status: 200, body: { items: [opsSudo] } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [ops] } })),
    on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/assets?limit=500`, () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const admin = ['assets:read', 'policies:read', 'policies:write', 'members:read', 'groups:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('command policies', () => {
  it('lists policies in the order they are tried, with their scope in words', async () => {
    server(admin, [opsSudo, noRm]);
    renderApp('/admin/command-policies');
    const rows = await screen.findAllByRole('row');
    const first = (await screen.findByRole('button', { name: 'Ops sudo' })).closest('tr') as HTMLElement;
    expect(rows.indexOf(first)).toBe(1);
    expect(within(first).getByText('alerter')).toBeInTheDocument();
    expect(await within(first).findByText('@ops')).toBeInTheDocument();
    expect(within(first).getByText('ssh')).toBeInTheDocument();
    const second = screen.getByRole('button', { name: 'No rm -rf /' }).closest('tr') as HTMLElement;
    expect(within(second).getByText('refuser')).toBeInTheDocument();
    expect(within(second).getByText('tout le monde')).toBeInTheDocument();
    expect(within(second).getByText('partout')).toBeInTheDocument();
    expect(screen.getByText('1 refus · 1 alertes · 0 exceptions actives')).toBeInTheDocument();
  });

  it('searches on the server', async () => {
    const calls = server(admin, [opsSudo, noRm]);
    renderApp('/admin/command-policies');
    await screen.findByRole('button', { name: 'No rm -rf /' });
    await userEvent.type(screen.getByRole('searchbox', { name: 'chercher une politique' }), 'sudo');
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'No rm -rf /' })).not.toBeInTheDocument();
    });
    expect(calls.some((c) => c.path === `${base}/command-policies?limit=200&q=sudo`)).toBe(true);
  });

  it('creates a policy and shows why the server refused a pattern', async () => {
    let n = 0;
    const calls = server(admin, [], [
      on('POST', `${base}/command-policies`, (c) => {
        n++;
        if (n === 1) {
          return { status: 400, body: { type: 'about:blank', title: 'Invalid request', status: 400, code: 'VALIDATION_FAILED', detail: 'pattern "(": missing closing )' } };
        }
        return { status: 201, body: { ...noRm, ...(c.body as object) } };
      }),
    ]);
    renderApp('/admin/command-policies');
    await userEvent.click(await screen.findByRole('button', { name: '+ nouvelle politique de commandes' }));
    const form = screen.getByRole('form', { name: 'nouvelle politique de commandes' });
    await userEvent.type(within(form).getByLabelText('nom'), 'No reboot');
    await userEvent.click(within(form).getByRole('radio', { name: 'expression régulière' }));
    await userEvent.type(within(form).getByLabelText('motifs'), '(');
    await userEvent.click(within(form).getByRole('button', { name: 'créer ↵' }));
    expect(await within(form).findByText(/missing closing/)).toBeInTheDocument();
    await userEvent.clear(within(form).getByLabelText('motifs'));
    await userEvent.type(within(form).getByLabelText('motifs'), 'reboot{enter}shutdown -r now{enter}{enter}');
    await userEvent.click(within(form).getByRole('radio', { name: 'exacte' }));
    await userEvent.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouvelle politique de commandes' })).not.toBeInTheDocument();
    });
    const posts = calls.filter((c) => c.method === 'POST');
    expect(posts[1]?.body).toEqual({
      name: 'No reboot',
      description: '',
      priority: 100,
      action: 'deny',
      match: 'exact',
      patterns: ['reboot', 'shutdown -r now'],
      ignore_case: true,
      status: 'active',
      protocols: [],
      subjects: { users: [], groups: [] },
      targets: { nodes: [], assets: [], accounts: [] },
    });
  });

  it('tests a command and shows which policy decides', async () => {
    const calls = server(['assets:read', 'policies:read'], [opsSudo, noRm], [
      on('POST', `${base}/command-simulation`, () => ({
        status: 200,
        body: {
          decision: 'alert',
          matches: [
            { policy_id: opsSudo.id, name: 'Ops sudo', status: 'active', priority: 10, action: 'alert', pattern: 'sudo', decides: true },
            { policy_id: noRm.id, name: 'No rm -rf /', status: 'active', priority: 100, action: 'deny', pattern: '^rm', decides: false },
          ],
        },
      })),
    ]);
    renderApp('/admin/command-policies');
    expect(await screen.findByText('No rm -rf /')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ nouvelle politique de commandes' })).not.toBeInTheDocument();
    const form = screen.getByRole('form', { name: 'Tester une commande' });
    await userEvent.type(within(form).getByLabelText('commande'), 'sudo rm -rf /');
    await userEvent.click(within(form).getByLabelText('essayer aussi les politiques désactivées'));
    await userEvent.click(within(form).getByRole('button', { name: 'simuler ↵' }));
    const status = await within(form).findByRole('status');
    expect(within(status).getByText('Exécutée, avec alerte')).toBeInTheDocument();
    expect(within(status).getByText('décide')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ command: 'sudo rm -rf /', protocol: 'ssh', include_disabled: true });
  });
});

describe('splitPatterns', () => {
  it('keeps one pattern per non-empty line, as written', () => {
    expect(splitPatterns('reboot\r\n\n  rm -rf / \n')).toEqual(['reboot', '  rm -rf / ']);
  });
});
