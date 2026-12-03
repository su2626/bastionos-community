// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

/** A WebSocket to a fake gateway, as in Terminal.test.tsx. */
class FakeSocket {
  static all: FakeSocket[] = [];
  static readonly OPEN = 1;
  readonly url: string;
  readyState = 0;
  binaryType = 'blob';
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeSocket.all.push(this);
    setTimeout(() => {
      this.readyState = 1;
      this.onopen?.();
    }, 0);
  }
  send(data: string) {
    this.sent.push(data);
  }
  close() {
    this.readyState = 3;
    this.onclose?.();
  }
  control(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  binary(s: string) {
    this.onmessage?.({ data: new TextEncoder().encode(s).buffer });
  }
}

const base = `/orgs/${ORG.id}`;
const account = (id: string, username: string, actions: string[]) => ({ id, username, credential_type: 'password', privileged: false, actions });
const targets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [{ id: 'n-web', name: 'web' }],
  assets: [
    { id: 'a-1', name: 'web-01', address: '10.0.0.11', platform: 'linux', tags: [], node_id: 'n-web', ssh_port: 22, accounts: [account('c-1', 'root', ['connect']), account('c-f', 'files', ['download'])] },
    { id: 'a-2', name: 'web-02', address: '10.0.0.12', platform: 'linux', tags: [], node_id: 'n-web', ssh_port: 22, accounts: [account('c-2', 'root', ['connect'])] },
    { id: 'a-3', name: 'pg-01', address: '10.0.1.5', platform: 'linux', tags: [], ssh_port: 22, accounts: [account('c-3', 'postgres', ['connect'])] },
  ],
};
const created = {
  id: 'r-1',
  org_id: ORG.id,
  user_id: 'u',
  username: 'alice',
  command: 'uptime',
  redacted: false,
  created_at: '2026-11-19T00:00:00Z',
  targets_total: 3,
  targets_refused: 1,
  targets_opened: 0,
  targets: [
    { account_id: 'c-1', asset_name: 'web-01', account_username: 'root' },
    { account_id: 'c-2', asset_name: 'web-02', account_username: 'root' },
    { account_id: 'c-3', asset_name: 'pg-01', account_username: 'postgres', refused: 'command_policy', policy_name: 'Pas de reboot' },
  ],
};

function server() {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', `${base}/my-targets`, () => ({ status: 200, body: targets })),
    on('GET', `${base}/adhoc-runs?limit=20`, () => ({ status: 200, body: { items: [{ ...created, targets: undefined }] } })),
    on('GET', `${base}/adhoc-runs/r-1`, () => ({
      status: 200,
      body: {
        ...created,
        targets: [
          { account_id: 'c-1', asset_name: 'web-01', account_username: 'root', connection_id: 'k-1', status: 'closed', reason: 'command_ended', exit_status: 0 },
          created.targets[1],
          created.targets[2],
        ],
      },
    })),
    on('POST', `${base}/adhoc-runs`, () => ({ status: 201, body: created })),
    on('POST', `${base}/adhoc-runs/r-1/tickets`, (c) => ({
      status: 201,
      body: { items: (c.body as { account_ids: string[] }).account_ids.map((id) => ({ account_id: id, ticket: `tk-${id}`, expires_at: '' })) },
    })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  FakeSocket.all = [];
  vi.stubGlobal('WebSocket', FakeSocket);
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('ad hoc commands', () => {
  it('runs a command on the chosen accounts and shows each output and exit status', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/adhoc');
    const run = await screen.findByRole('button', { name: 'Lancer sur 0 comptes' });
    expect(run).toBeDisabled();
    // An account without connect cannot be chosen.
    expect(screen.queryByRole('checkbox', { name: 'files@web-01' })).toBeNull();
    await user.click(screen.getByRole('checkbox', { name: 'sélectionner les comptes du dossier web' }));
    await user.click(screen.getByRole('checkbox', { name: 'postgres@pg-01' }));
    expect(screen.getByText('3 / 500 comptes sélectionnés')).toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: 'commande' }), 'uptime');
    await user.click(screen.getByRole('button', { name: 'Lancer sur 3 comptes' }));

    await waitFor(() => { expect(FakeSocket.all).toHaveLength(2); });
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/adhoc-runs`)?.body).toEqual({ command: 'uptime', account_ids: ['c-1', 'c-2', 'c-3'] });
    // The target refused by a policy gets no ticket.
    expect(calls.find((c) => c.path.endsWith('/tickets'))?.body).toEqual({ account_ids: ['c-1', 'c-2'] });
    await waitFor(() => { expect(FakeSocket.all[0]?.sent[0]).toBe(JSON.stringify({ type: 'start', ticket: 'tk-c-1' })); });
    const [a, b] = FakeSocket.all as [FakeSocket, FakeSocket];
    a.control({ type: 'ready', mode: 'exec', connection: 'k-1' });
    a.binary('\x1b[32mup 3 days\x1b[0m\r\n');
    a.control({ type: 'exit', status: 0, reason: 'command_ended' });
    a.close();
    b.control({ type: 'ready', mode: 'exec', connection: 'k-2' });
    b.binary('command not found\r\n');
    b.control({ type: 'exit', status: 127, reason: 'command_ended' });
    b.close();

    const results = await screen.findByRole('region', { name: 'Résultats' });
    expect(await within(results).findByText('up 3 days')).toBeInTheDocument();
    expect(within(results).getByText('code 0')).toBeInTheDocument();
    expect(within(results).getByText('code 127')).toBeInTheDocument();
    expect(within(results).getByText('refusée par la politique « Pas de reboot »')).toBeInTheDocument();
    expect(within(results).getByText('1 réussies · 1 en échec · 1 refusées · 0 en cours')).toBeInTheDocument();
    // Only failures and refusals.
    await user.click(within(results).getByRole('tab', { name: 'Échecs et refus' }));
    expect(within(results).queryByText('code 0')).toBeNull();
    // The same targets and command, kept for the next one.
    await user.click(screen.getByRole('button', { name: 'Nouvelle commande' }));
    expect(screen.getByRole('textbox', { name: 'commande' })).toHaveValue('uptime');
    expect(screen.getByRole('button', { name: 'Lancer sur 3 comptes' })).toBeEnabled();
  });

  it('lists the past runs and shows what became of each target', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/adhoc');
    await user.click(await screen.findByRole('button', { name: 'voir le lancement de uptime' }));
    const past = await screen.findByRole('region', { name: 'Lancement' });
    expect(await within(past).findByText('code 0')).toBeInTheDocument();
    expect(within(past).getByText('en attente')).toBeInTheDocument();
    expect(within(past).getByText('refusée par la politique « Pas de reboot »')).toBeInTheDocument();
  });
});
