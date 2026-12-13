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
const now = Date.now();
const share = {
  id: 'sh-1',
  connection_id: 'k-1',
  owner_id: 'u-bob',
  owner_username: 'bob',
  user_id: 'u-carol',
  username: 'carol',
  mode: 'observe',
  created_at: new Date(now).toISOString(),
  expires_at: new Date(now + 3600_000).toISOString(),
  in_force: true,
  asset_name: 'web-01',
  account_username: 'root',
};
const conn = {
  id: 'k-2',
  org_id: ORG.id,
  user_id: 'u-me',
  username: 'me',
  asset_id: 'a-1',
  asset_name: 'db-01',
  account_id: 'c-1',
  account_username: 'deploy',
  protocol: 'ssh',
  gateway: 'gw',
  client_address: '192.0.2.1',
  status: 'active',
  reason: '',
  authorized_at: new Date(now - 60_000).toISOString(),
  expires_at: new Date(now + 3600_000).toISOString(),
  started_at: new Date(now - 60_000).toISOString(),
};

function server(extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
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

describe('session sharing', () => {
  it('joins an invitation, types only with control, and stops when revoked', async () => {
    const calls = server([
      on('GET', `${base}/my-shares`, () => ({ status: 200, body: { items: [share] } })),
      on('GET', `${base}/my-connections`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/shares/sh-1/tickets`, () => ({ status: 201, body: { ticket: 'join-1', expires_at: new Date().toISOString() } })),
    ]);
    const user = userEvent.setup();
    renderApp('/shares');
    await user.click(await screen.findByRole('button', { name: 'rejoindre la session de bob sur root@web-01' }));
    await user.click(screen.getByRole('button', { name: 'rejoindre' }));
    await waitFor(() => { expect(FakeSocket.all[0]?.sent[0]).toBe(JSON.stringify({ type: 'join', ticket: 'join-1' })); });
    expect(calls.some((c) => c.method === 'POST' && c.path === `${base}/shares/sh-1/tickets`)).toBe(true);
    const ws = FakeSocket.all[0] as FakeSocket;
    ws.control({ type: 'ready', mode: 'join', access: 'observe', channel: 1, cols: 90, rows: 25 });
    ws.binary('$ uptime\r\n');
    expect(await screen.findByText('vous observez')).toBeInTheDocument();
    expect(await screen.findByText('$ uptime')).toBeInTheDocument();
    // An observer has no keyboard.
    expect(screen.queryByRole('textbox', { name: 'clavier de la session partagée root@web-01' })).toBeNull();

    ws.control({ type: 'access', access: 'control' });
    expect(await screen.findByText('vous avez la main')).toBeInTheDocument();
    const keys = await screen.findByRole('textbox', { name: 'clavier de la session partagée root@web-01' });
    await user.type(keys, 'ls{Enter}');
    await waitFor(() => { expect(ws.sent.slice(1).join('')).toBe('ls\r'); });

    ws.control({ type: 'access', access: 'observe', control_refused: true });
    expect(await screen.findByText(/vos propres droits ne vous permettent pas/)).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'clavier de la session partagée root@web-01' })).toBeNull();

    ws.control({ type: 'exit', reason: 'share_revoked' });
    ws.close();
    expect(await screen.findByText('L’invitation a été révoquée.')).toBeInTheDocument();
  });

  it('invites a member to an open session, hands over control and revokes', async () => {
    let shares: Record<string, unknown>[] = [];
    const calls = server([
      on('GET', `${base}/my-shares`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/my-connections`, () => ({ status: 200, body: { items: [conn] } })),
      on('GET', `${base}/connections/k-2/shares`, () => ({ status: 200, body: { items: shares } })),
      on('POST', `${base}/connections/k-2/shares`, (c) => {
        const b = c.body as { username: string; mode: string };
        shares = [{ ...share, id: 'sh-2', connection_id: 'k-2', owner_username: 'me', username: b.username, mode: b.mode, joined_at: new Date().toISOString() }];
        return { status: 201, body: shares[0] };
      }),
      on('PATCH', `${base}/shares/sh-2`, (c) => {
        shares = [{ ...shares[0], mode: (c.body as { mode: string }).mode }];
        return { status: 200, body: shares[0] };
      }),
      on('POST', `${base}/shares/sh-2/revoke`, () => {
        shares = [{ ...shares[0], in_force: false, revoked_at: new Date().toISOString() }];
        return { status: 200, body: shares[0] };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/shares');
    expect(await screen.findByText('Personne ne vous a invité à une session ouverte.')).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'partager la session deploy@db-01' }));
    const form = screen.getByRole('form', { name: 'inviter quelqu’un' });
    await user.type(within(form).getByLabelText('identifiant'), ' carol ');
    await user.click(within(form).getByRole('button', { name: 'co-piloter' }));
    await user.click(within(form).getByRole('button', { name: 'inviter' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/connections/k-2/shares`)?.body).toEqual({
        username: 'carol',
        mode: 'control',
        expires_in_minutes: 60,
      });
    });
    const list = await screen.findByRole('list', { name: 'invitations en cours' });
    expect(await within(list).findByText('connecté')).toBeInTheDocument();
    await user.click(within(list).getByRole('button', { name: 'reprendre la main à carol' }));
    await waitFor(() => { expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ mode: 'observe' }); });
    await user.click(await within(list).findByRole('button', { name: 'donner la main à carol' }));
    await user.click(screen.getByRole('button', { name: 'révoquer l’invitation de carol' }));
    expect(await screen.findByText('Aucune invitation en cours.')).toBeInTheDocument();
  });

  it('invites a guest by link, shows the link once, lets them in and cuts them off', async () => {
    let shares: Record<string, unknown>[] = [];
    const calls = server([
      on('GET', `${base}/my-shares`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/my-connections`, () => ({ status: 200, body: { items: [conn] } })),
      on('GET', `${base}/connections/k-2/shares`, () => ({ status: 200, body: { items: shares } })),
      on('POST', `${base}/connections/k-2/guest-shares`, (c) => {
        const b = c.body as { name: string; mode: string };
        shares = [{ ...share, id: 'sh-g', user_id: 'sh-g', connection_id: 'k-2', owner_username: 'me', username: b.name, mode: b.mode, guest: true,
          expires_at: new Date(now + 1800_000).toISOString() }];
        return { status: 201, body: { share: shares[0], token: 'tok-123' } };
      }),
      on('POST', `${base}/shares/sh-g/admit`, () => {
        shares = [{ ...shares[0], guest_admitted_at: new Date().toISOString() }];
        return { status: 200, body: shares[0] };
      }),
      on('POST', `${base}/shares/sh-g/revoke`, () => {
        shares = [{ ...shares[0], in_force: false, revoked_at: new Date().toISOString() }];
        return { status: 200, body: shares[0] };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/shares');
    await user.click(await screen.findByRole('button', { name: 'partager la session deploy@db-01' }));
    await user.click(screen.getByRole('button', { name: 'un invité sans compte' }));
    const form = screen.getByRole('form', { name: 'Inviter par lien' });
    expect(within(form).getByRole('spinbutton')).toHaveValue(30);
    await user.type(within(form).getByLabelText('Nom de l’invité'), 'Jean, support Acme');
    await user.click(within(form).getByRole('button', { name: 'créer le lien' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/connections/k-2/guest-shares`)?.body).toEqual({
        name: 'Jean, support Acme',
        mode: 'observe',
        expires_in_minutes: 30,
      });
    });
    expect(await screen.findByText(`${window.location.origin}/guest#tok-123`)).toBeInTheDocument();
    const list = await screen.findByRole('list', { name: 'invitations en cours' });
    expect(await within(list).findByText('lien pas encore ouvert')).toBeInTheDocument();

    // The guest opened the link: the user sees from where, and lets them in.
    shares = [{ ...shares[0], guest_opened_at: new Date().toISOString(), guest_address: '198.51.100.7' }];
    expect(await within(list).findByText('attend d’être admis', undefined, { timeout: 7000 })).toBeInTheDocument();
    expect(within(list).getByText(/depuis 198\.51\.100\.7/)).toBeInTheDocument();
    await user.click(within(list).getByRole('button', { name: 'admettre Jean, support Acme' }));
    expect(await within(list).findByText('admis')).toBeInTheDocument();
    await user.click(within(list).getByRole('button', { name: 'révoquer l’invitation de Jean, support Acme' }));
    expect(await screen.findByText('Aucune invitation en cours.')).toBeInTheDocument();
  }, 15000);
});

describe('guest page', () => {
  afterEach(() => { sessionStorage.clear(); });

  const state = (status: string, extra: Record<string, unknown> = {}) => ({
    status, mode: 'observe', owner_username: 'bob', asset_name: 'web-01', account_username: 'root', guest_name: 'Jean',
    expires_at: new Date(now + 1800_000).toISOString(), watermark: true, ...extra,
  });

  it('claims the link, waits to be let in, then watches with the guest watermark', async () => {
    let current = state('waiting');
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 401, body: { type: 'x', title: 'no', status: 401, code: 'UNAUTHENTICATED' } })),
      on('POST', '/guest/claim', () => ({ status: 200, body: { claim: 'cl-1', state: current } })),
      on('POST', '/guest/state', () => ({ status: 200, body: current })),
      on('POST', '/guest/tickets', () => ({ status: 201, body: { ticket: 'g-1', expires_at: new Date().toISOString() } })),
    ]);
    window.history.replaceState(null, '', '/guest#tok-123');
    renderApp('/guest');
    expect(await screen.findByText(/bob a été prévenu/)).toBeInTheDocument();
    // The secret left the address bar for the tab's storage.
    expect(window.location.hash).toBe('');
    expect(JSON.parse(sessionStorage.getItem('bastionos.guest') ?? '{}')).toEqual({ token: 'tok-123', claim: 'cl-1' });
    expect(calls.find((c) => c.path === '/guest/claim')?.body).toEqual({ token: 'tok-123' });

    current = state('admitted');
    await waitFor(() => { expect(FakeSocket.all[0]?.sent[0]).toBe(JSON.stringify({ type: 'join', ticket: 'g-1' })); }, { timeout: 5000 });
    expect(calls.find((c) => c.path === '/guest/tickets')?.body).toEqual({ token: 'tok-123', claim: 'cl-1' });
    const ws = FakeSocket.all[0] as FakeSocket;
    ws.control({ type: 'ready', mode: 'join', access: 'observe', channel: 1, cols: 80, rows: 24 });
    ws.binary('$ uptime\r\n');
    expect(await screen.findByText('$ uptime')).toBeInTheDocument();
    expect(screen.getByText('vous observez')).toBeInTheDocument();
    expect(screen.getByTestId('watermark').textContent).toContain('Jean (invité)');
  }, 10000);

  it('says so when the link was opened in another browser', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 401, body: { type: 'x', title: 'no', status: 401, code: 'UNAUTHENTICATED' } })),
      on('POST', '/guest/claim', () => ({ status: 409, body: { type: 'x', title: 'used', status: 409, code: 'GUEST_LINK_USED' } })),
    ]);
    window.history.replaceState(null, '', '/guest#tok-9');
    renderApp('/guest');
    expect(await screen.findByText(/déjà été ouvert dans un autre navigateur/)).toBeInTheDocument();
  });
});
