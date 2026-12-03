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
  send(data: string | Uint8Array) {
    this.sent.push(typeof data === 'string' ? data : new TextDecoder().decode(data));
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
const started = new Date(Date.now() - 5 * 60_000).toISOString();
const live = {
  id: '0193a9b0-0000-7000-8000-0000000c0001',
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
  authorized_at: started,
  expires_at: new Date(Date.now() + 6 * 3600_000).toISOString(),
  started_at: started,
  last_seen_at: new Date().toISOString(),
};

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [live] } })),
    on('GET', `${base}/connections/${live.id}`, () => ({ status: 200, body: live })),
    ...extra,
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
});

describe('live monitoring', () => {
  it('offers to watch only to those with sessions:monitor', async () => {
    server(['assets:read', 'sessions:read', 'sessions:terminate']);
    renderApp('/admin/sessions');
    await screen.findByText('root@prd-web-01');
    expect(screen.queryByRole('link', { name: /regarder en direct/ })).toBeNull();
  });

  it('watches a session read-only, with a reason, until the view is withdrawn', async () => {
    const calls = server(['assets:read', 'sessions:read', 'sessions:monitor'], [
      on('POST', `${base}/connections/${live.id}/monitor-tickets`, () => ({
        status: 201,
        body: { ticket: 'watch-1', monitor_id: 'm-1', expires_at: new Date().toISOString() },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sessions');
    await user.click(await screen.findByRole('link', { name: 'regarder en direct la connexion de bob sur root@prd-web-01' }));
    const form = await screen.findByRole('form', { name: 'demander à regarder la session' });
    const go = within(form).getByRole('button', { name: /regarder/ });
    expect(go).toBeDisabled();
    await user.type(within(form).getByLabelText('raison'), '  incident 42 ');
    await user.click(go);

    await waitFor(() => { expect(FakeSocket.all[0]?.sent[0]).toBe(JSON.stringify({ type: 'watch', ticket: 'watch-1' })); });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ reason: 'incident 42' });
    const ws = FakeSocket.all[0] as FakeSocket;
    ws.control({ type: 'ready', mode: 'watch', channel: 1, cols: 100, rows: 30 });
    ws.binary('$ echo one\r\none\r\n');
    expect(await screen.findByText('en direct · canal #1 · 100×30')).toBeInTheDocument();
    expect(await screen.findByText('$ echo one')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'écran de bob sur root@prd-web-01, en direct' })).toBeInTheDocument();
    // Read-only: typing sends nothing.
    await user.keyboard('ls{Enter}');
    expect(ws.sent).toHaveLength(1);
    ws.control({ type: 'resize', cols: 120, rows: 40 });
    expect(await screen.findByText('en direct · canal #1 · 120×40')).toBeInTheDocument();

    ws.control({ type: 'exit', reason: 'monitor_revoked' });
    ws.close();
    expect(await screen.findByText('Vous n’avez plus le droit de regarder les sessions : la vue s’est arrêtée.')).toBeInTheDocument();
    // The last screen stays, and the form is back to start again.
    expect(screen.getByText('$ echo one')).toBeInTheDocument();
    expect(screen.getByRole('form', { name: 'demander à regarder la session' })).toBeInTheDocument();
  });

  it('says when the connection has ended', async () => {
    server(['assets:read', 'sessions:monitor'], [
      on('POST', `${base}/connections/${live.id}/monitor-tickets`, () => ({
        status: 409,
        body: { type: 'about:blank', title: 'Ended', status: 409, code: 'CONNECTION_ENDED' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${live.id}/live`);
    const form = await screen.findByRole('form', { name: 'demander à regarder la session' });
    await user.type(within(form).getByLabelText('raison'), 'audit');
    await user.click(within(form).getByRole('button', { name: /regarder/ }));
    expect(await screen.findByText('Cette connexion n’est plus ouverte.')).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('refuses a view the gateway refuses', async () => {
    server(['assets:read', 'sessions:monitor'], [
      on('POST', `${base}/connections/${live.id}/monitor-tickets`, () => ({
        status: 201,
        body: { ticket: 'watch-2', monitor_id: 'm-2', expires_at: new Date().toISOString() },
      })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${live.id}/live`);
    const form = await screen.findByRole('form', { name: 'demander à regarder la session' });
    await user.type(within(form).getByLabelText('raison'), 'audit');
    await user.click(within(form).getByRole('button', { name: /regarder/ }));
    await waitFor(() => { expect(FakeSocket.all[0]?.sent).toHaveLength(1); });
    (FakeSocket.all[0] as FakeSocket).control({ type: 'error', code: 'CONNECTION_ELSEWHERE' });
    expect(await screen.findByText('Cette connexion n’est plus ouverte sur cette passerelle.')).toBeInTheDocument();
  });
});
