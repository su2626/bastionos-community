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
  actions: ['download', 'upload'],
  authorized_at: started,
  expires_at: '2026-11-18T09:00:00Z',
  started_at: started,
};
let n = 0;
const xfer = (operation: string, path: string, outcome: string, extra: Record<string, unknown> = {}) => ({
  id: `0193a9b0-0000-7000-8000-0000000f${String(++n).padStart(4, '0')}`,
  connection_id: connId,
  channel: 1,
  operation,
  path,
  target_path: '',
  bytes: 0,
  outcome,
  started_at: started,
  ended_at: started,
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

describe('file transfers', () => {
  it('links a connection to its files for those who may read sessions', async () => {
    server(['assets:read', 'sessions:read']);
    renderApp('/admin/sessions');
    expect(await screen.findByRole('link', { name: /fichiers de la connexion de bob/ })).toHaveAttribute(
      'href',
      `/admin/sessions/${connId}/transfers`,
    );
  });

  it('has no files link without the permission', async () => {
    server(['assets:read', 'sessions:terminate']);
    renderApp('/admin/sessions');
    await screen.findByRole('button', { name: /terminer/ });
    expect(screen.queryByRole('link', { name: /fichiers/ })).not.toBeInTheDocument();
  });

  it('lists the operations of a connection, page by page', async () => {
    server(['assets:read', 'sessions:read'], [
      on('GET', `${base}/connections/${connId}/transfers?limit=100`, () => ({
        status: 200,
        body: {
          items: [
            xfer('download', '/etc/hosts', 'ok', { bytes: 2048 }),
            xfer('rename', 'a.txt', 'failed', { target_path: 'b.txt' }),
            xfer('upload', '/tmp/x', 'denied'),
          ],
          next_cursor: 'c2',
        },
      })),
      on('GET', `${base}/connections/${connId}/transfers?cursor=c2&limit=100`, () => ({
        status: 200,
        body: { items: [xfer('upload', 'big.iso', 'interrupted', { bytes: 3 * 1024 * 1024 })] },
      })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/transfers`);
    const hosts = (await screen.findByText('/etc/hosts')).closest('tr') as HTMLElement;
    expect(within(hosts).getByText('réception')).toBeInTheDocument();
    expect(within(hosts).getByText('2.0 Kio')).toBeInTheDocument();
    expect(within(hosts).getByText('fait')).toBeInTheDocument();
    const rename = screen.getByText('a.txt').closest('tr') as HTMLElement;
    expect(within(rename).getByText(/b\.txt/)).toBeInTheDocument();
    expect(within(rename).getByText('échec')).toBeInTheDocument();
    expect(within(screen.getByText('/tmp/x').closest('tr') as HTMLElement).getByText('refusé')).toBeInTheDocument();
    expect(screen.getByText(/session de bob sur root@prd-web-01/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /suivant/ }));
    const iso = (await screen.findByText('big.iso')).closest('tr') as HTMLElement;
    expect(within(iso).getByText('interrompu')).toBeInTheDocument();
    expect(within(iso).getByText('3.0 Mio')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /suivant/ })).toBeDisabled();
  });

  it('says when nothing went over SFTP', async () => {
    server(['assets:read', 'sessions:read'], [
      on('GET', `${base}/connections/${connId}/transfers?limit=100`, () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp(`/admin/sessions/${connId}/transfers`);
    expect(await screen.findByText(/Aucun fichier lu ni modifié/)).toBeInTheDocument();
  });
});
