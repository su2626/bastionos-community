// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const connId = '0193a9b0-0000-7000-8000-0000000c0000';
const started = '2026-11-18T01:00:00Z';
const conn = {
  id: connId,
  org_id: ORG.id,
  user_id: '0193a9b0-0000-7000-8000-000000000102',
  username: 'bob',
  asset_id: '0193a9b0-0000-7000-8000-00000000b001',
  asset_name: 'prd-web-01',
  account_id: '0193a9b0-0000-7000-8000-00000000d001',
  account_username: 'root',
  protocol: 'ssh',
  gateway: 'spiffe://bastionos/gateway/ssh/gw-0',
  client_address: '192.0.2.10',
  status: 'active',
  reason: '',
  actions: ['connect'],
  authorized_at: started,
  expires_at: '2026-11-18T09:00:00Z',
  started_at: started,
};
let n = 0;
const cmd = (source: string, command: string, extra: Record<string, unknown> = {}) => ({
  id: `0193a9b0-0000-7000-8000-0000000e${String(++n).padStart(4, '0')}`,
  connection_id: connId,
  channel: 1,
  source,
  command,
  redacted: false,
  truncated: false,
  started_at: started,
  ...extra,
});

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/connections/${connId}`, () => ({ status: 200, body: conn })),
    on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [conn] } })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('commands', () => {
  it('links a connection to its commands for those who may read sessions', async () => {
    server(['assets:read', 'sessions:read']);
    renderApp('/admin/sessions');
    expect(await screen.findByRole('link', { name: /commandes de la connexion de bob/ })).toHaveAttribute(
      'href',
      `/admin/sessions/${connId}/commands`,
    );
  });

  it('has no commands link without the permission', async () => {
    server(['assets:read', 'sessions:terminate']);
    renderApp('/admin/sessions');
    await screen.findByRole('button', { name: /terminer/ });
    expect(screen.queryByRole('link', { name: /commandes/ })).not.toBeInTheDocument();
  });

  it('lists the commands of a connection, page by page', async () => {
    server(['assets:read', 'sessions:read'], [
      on('GET', `${base}/connections/${connId}/commands?limit=100`, () => ({
        status: 200,
        body: {
          items: [
            cmd('exec', 'uptime', { exit_status: 0, ended_at: started }),
            cmd('exec', 'false', { exit_status: 1, ended_at: started }),
            cmd('terminal', 'export DB_PASSWORD=***', { channel: 2, redacted: true }),
            cmd('terminal', 'reboot', { channel: 2, policy: { id: '0193a9b0-0000-7000-8000-00000000f101', name: 'No reboot', version: 2, action: 'deny' } }),
          ],
          next_cursor: 'c2',
        },
      })),
      on('GET', `${base}/connections/${connId}/commands?cursor=c2&limit=100`, () => ({
        status: 200,
        body: { items: [cmd('terminal', 'echo c\necho d', { truncated: true })] },
      })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/commands`);
    const uptime = (await screen.findByText('uptime')).closest('tr') as HTMLElement;
    expect(within(uptime).getByText('commande ssh')).toBeInTheDocument();
    expect(within(uptime).getByText('0')).toHaveClass('st-go');
    expect(within(screen.getByText('false').closest('tr') as HTMLElement).getByText('1')).toHaveClass('st-red');
    const secret = screen.getByText('export DB_PASSWORD=***').closest('tr') as HTMLElement;
    expect(within(secret).getByText('masqué')).toBeInTheDocument();
    expect(within(secret).getByText('terminal')).toBeInTheDocument();
    expect(within(secret).getByText('—')).toBeInTheDocument();
    expect(within(secret).getByText('#2')).toBeInTheDocument();
    expect(screen.getByText(/session de bob sur root@prd-web-01/)).toBeInTheDocument();
    const refused = within(screen.getByText('reboot').closest('tr') as HTMLElement).getByText('refusée · No reboot');
    expect(refused).toHaveClass('st-red');
    expect(refused).toHaveAttribute('title', 'Politique « No reboot », version 2');

    await user.click(screen.getByRole('button', { name: /suivant/ }));
    const lines = (await screen.findByText(/echo c/)).closest('tr') as HTMLElement;
    expect(within(lines).getByText('tronqué')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /suivant/ })).toBeDisabled();
  });

  it('says when no command was observed', async () => {
    server(['assets:read', 'sessions:read'], [
      on('GET', `${base}/connections/${connId}/commands?limit=100`, () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp(`/admin/sessions/${connId}/commands`);
    expect(await screen.findByText(/Aucune commande observée/)).toBeInTheDocument();
  });
});
