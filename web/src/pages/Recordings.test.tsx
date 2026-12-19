// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { capIdle, CastTooLargeError, eventsUntil, parseCast, parseSize } from '../lib/recordings';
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
  status: 'closed',
  reason: 'client_disconnected',
  authorized_at: started,
  expires_at: '2026-11-18T09:00:00Z',
  started_at: started,
  ended_at: '2026-11-18T01:10:00Z',
};
const rec = (channel: number, status: 'stored' | 'failed' | 'purged') => ({
  id: `0193a9b0-0000-7000-8000-0000000e000${String(channel)}`,
  connection_id: connId,
  channel,
  status,
  size_bytes: 2048,
  started_at: started,
  ended_at: '2026-11-18T01:05:00Z',
  ...(status === 'purged' ? { purged_at: '2027-05-17T03:47:00Z' } : {}),
});
const cast = [
  JSON.stringify({ version: 2, width: 80, height: 24, timestamp: 1795000000, command: 'uptime' }),
  JSON.stringify([0.5, 'o', 'ran: uptime\r\n']),
  JSON.stringify([1.0, 'r', '120x40']),
  JSON.stringify([600, 'o', 'bye\r\n']),
  '',
].join('\n');

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/connections/${connId}`, () => ({ status: 200, body: conn })),
    ...extra,
  ]);
}

const auditor = ['assets:read', 'sessions:read', 'recordings:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('recordings', () => {
  it('parses asciicast and shortens pauses', () => {
    const c = parseCast(cast);
    expect(c).toMatchObject({ width: 80, height: 24, command: 'uptime', duration: 600 });
    expect(c.events.map((e) => e.kind)).toEqual(['o', 'r', 'o']);
    const short = capIdle(c, 2);
    expect(short.duration).toBe(3);
    expect(short.events.map((e) => e.t)).toEqual([0.5, 1, 3]);
    expect(eventsUntil(short, 0)).toBe(0);
    expect(eventsUntil(short, 1)).toBe(2);
    expect(eventsUntil(short, 99)).toBe(3);
    expect(parseSize('120x40')).toEqual({ cols: 120, rows: 40 });
    expect(parseSize('0x40')).toBeNull();
    expect(() => parseCast('{"version":1}')).toThrow();
    expect(() => parseCast(cast + '[1, "o", "cut')).toThrow();
    // A terminal the browser cannot draw: in the header or in a resize.
    const big = JSON.stringify({ version: 2, width: 10000, height: 10000 });
    expect(() => parseCast(big)).toThrow(CastTooLargeError);
    expect(() => parseCast(cast + JSON.stringify([601, 'r', '10000x10000']))).toThrow(CastTooLargeError);
    expect(() => parseCast(JSON.stringify({ version: 2, width: 0, height: 24 }))).toThrow();
  });

  it('tells a desktop recording, sized in pixels, from a terminal one', () => {
    expect(parseCast(cast).kind).toBe('terminal');
    const desk = [
      JSON.stringify({ version: 2, width: 1920, height: 1080, command: 'rdp', bastion_kind: 'guacamole' }),
      JSON.stringify([0.1, 'o', '4.size,1.0,4.1920,4.1080;']),
      JSON.stringify([0.2, 'o', '4.sync,3.200;']),
    ].join('\n');
    const d = parseCast(desk);
    expect(d).toMatchObject({ kind: 'guacamole', width: 1920, height: 1080, command: 'rdp' });
    expect(d.events.map((e) => e.data).join('')).toBe('4.size,1.0,4.1920,4.1080;4.sync,3.200;');
    // Large in pixels is not too large: the player scales the desktop.
    expect(parseCast(JSON.stringify({ version: 2, width: 8192, height: 8192, bastion_kind: 'guacamole' })).kind).toBe('guacamole');
    expect(() => parseCast(JSON.stringify({ version: 2, width: 80, height: 24, bastion_kind: 'video' }))).toThrow();
  });

  it('links a connection to its recordings for auditors only', async () => {
    server(auditor, [on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [{ ...conn, status: 'active', ended_at: undefined }] } }))]);
    renderApp('/admin/sessions');
    expect(await screen.findByRole('link', { name: /enregistrements de la connexion de bob/ })).toHaveAttribute(
      'href',
      `/admin/sessions/${connId}/recordings`,
    );
  });

  it('has no recordings link without the permission', async () => {
    server(['assets:read', 'sessions:read'], [
      on('GET', `${base}/connections?open=true&limit=50`, () => ({ status: 200, body: { items: [{ ...conn, status: 'active', ended_at: undefined }] } })),
    ]);
    renderApp('/admin/sessions');
    await screen.findByText('root@prd-web-01');
    expect(screen.queryByRole('link', { name: /enregistrements/ })).not.toBeInTheDocument();
  });

  it('asks a video of a stored channel, for exporters with Compliance Center', async () => {
    const calls = server([...auditor, 'recordings:export'], [
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'compliance-center', entitled: true, configured: true }] } })),
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored'), rec(2, 'failed')] } })),
      on('POST', `${base}/recording-exports`, () => ({ status: 202, body: { id: '0193a9b0-0000-7000-8000-0000000f0001', status: 'queued' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/recordings`);
    const failed = (await screen.findByText('#2')).closest('tr') as HTMLElement;
    expect(within(failed).queryByRole('button')).not.toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /raccourcir les pauses/ }));
    await user.click(await screen.findByRole('button', { name: 'exporter le canal 1 en vidéo' }));
    expect(await screen.findByRole('button', { name: 'exporter le canal 1 en vidéo' })).toHaveTextContent('vidéo demandée');
    const post = calls.find((c) => c.method === 'POST' && c.path.endsWith('/recording-exports'));
    expect(post?.body).toMatchObject({ connection_id: connId, channel: 1, idle_limit_seconds: 3 });
    expect(screen.getByRole('link', { name: 'voir les vidéos' })).toHaveAttribute('href', '/admin/compliance?tab=videos');
    // Nothing is replayed to make it: the module reads the recording, audited.
    expect(calls.some((c) => c.path.endsWith('/recordings/1'))).toBe(false);
  });

  it('offers no video without the permission', async () => {
    server(auditor, [
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'compliance-center', entitled: true, configured: true }] } })),
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored')] } })),
    ]);
    renderApp(`/admin/sessions/${connId}/recordings`);
    await screen.findByRole('button', { name: 'rejouer le canal 1' });
    expect(screen.queryByRole('button', { name: /en vidéo/ })).not.toBeInTheDocument();
  });

  it('replays a channel only when asked', async () => {
    const calls = server(auditor, [
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored'), rec(2, 'failed'), rec(4, 'purged')] } })),
      on('GET', `${base}/connections/${connId}/recordings/1`, () => ({ status: 200, raw: cast, type: 'application/x-asciicast' })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/recordings`);
    const row = (await screen.findByText('#2')).closest('tr') as HTMLElement;
    expect(within(row).getByText('perdu')).toBeInTheDocument();
    expect(within(row).queryByRole('button')).not.toBeInTheDocument();
    // A recording deleted by retention says so, and cannot be replayed.
    const purged = screen.getByText('#4').closest('tr') as HTMLElement;
    expect(within(purged).getByText('purgé')).toHaveAttribute('title', expect.stringMatching(/^Supprimé du stockage par la rétention le 17\/05\/2027/));
    expect(within(purged).queryByRole('button')).not.toBeInTheDocument();
    expect(screen.getByText(/session de bob sur root@prd-web-01/)).toBeInTheDocument();
    // Opening the page replays nothing: every replay is audited.
    expect(calls.some((c) => c.path.endsWith('/recordings/1'))).toBe(false);

    await user.click(screen.getByRole('button', { name: 'rejouer le canal 1' }));
    expect(await screen.findByRole('img', { name: 'écran du canal 1 sur root@prd-web-01' })).toBeInTheDocument();
    expect(screen.getByText('uptime')).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith('/recordings/1'))).toHaveLength(1);

    // To the end: everything written, at the recorded size.
    const term = () => screen.getByRole('img', { name: 'écran du canal 1 sur root@prd-web-01' });
    await user.click(screen.getByRole('button', { name: 'fin ⇥' }));
    await waitFor(() => {
      expect(term().textContent).toContain('bye');
    });
    expect(term().textContent).toContain('ran: uptime');
    expect(term().querySelectorAll('.term-row')).toHaveLength(40);
    expect(screen.getByText('00:03 / 00:03')).toBeInTheDocument();

    // Back before the last output: replayed from the start.
    fireEvent.change(screen.getByRole('slider', { name: 'position dans l’enregistrement' }), { target: { value: '0.7' } });
    await waitFor(() => {
      expect(term().textContent).not.toContain('bye');
    });
    expect(term().textContent).toContain('ran: uptime');
    expect(term().querySelectorAll('.term-row')).toHaveLength(24);

    // Playing from the end starts over.
    await user.click(screen.getByRole('button', { name: 'fin ⇥' }));
    await user.click(screen.getByRole('button', { name: 'lecture' }));
    expect(screen.getByRole('button', { name: 'pause' })).toBeInTheDocument();
  });

  it('opens a channel at the moment of a search hit', async () => {
    const calls = server(auditor, [
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored')] } })),
      on('GET', `${base}/connections/${connId}/recordings/1`, () => ({ status: 200, raw: cast, type: 'application/x-asciicast' })),
    ]);
    renderApp(`/admin/sessions/${connId}/recordings?channel=1&at=600`);
    const term = await screen.findByRole('img', { name: 'écran du canal 1 sur root@prd-web-01' });
    await waitFor(() => {
      expect(term.textContent).toContain('bye');
    });
    // 600 s of recording replay in 3 s, idle time shortened.
    expect(screen.getByText('00:03 / 00:03')).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith('/recordings/1'))).toHaveLength(1);
  });

  it('refuses a damaged recording', async () => {
    server(auditor, [
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored'), rec(3, 'stored')] } })),
      on('GET', `${base}/connections/${connId}/recordings/1`, () => ({
        status: 409,
        body: { type: 'about:blank', title: 'corrupt', status: 409, code: 'RECORDING_CORRUPT' },
      })),
      on('GET', `${base}/connections/${connId}/recordings/3`, () => ({ status: 200, raw: 'not a recording', type: 'application/x-asciicast' })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/recordings`);
    await user.click(await screen.findByRole('button', { name: 'rejouer le canal 1' }));
    expect(await screen.findByText(/a été modifié : il n’est pas rejoué/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'rejouer le canal 3' }));
    expect(await screen.findByText(/L’enregistrement est illisible/)).toBeInTheDocument();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'réessayer le téléchargement' })).not.toBeInTheDocument();
  });

  it('retries a failed download only when asked', async () => {
    let fail = true;
    const calls = server(auditor, [
      on('GET', `${base}/connections/${connId}/recordings`, () => ({ status: 200, body: { items: [rec(1, 'stored')] } })),
      on('GET', `${base}/connections/${connId}/recordings/1`, () =>
        fail
          ? { status: 503, body: { type: 'about:blank', title: 'unavailable', status: 503, code: 'RECORDING_STORAGE' } }
          : { status: 200, raw: cast, type: 'application/x-asciicast' },
      ),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/sessions/${connId}/recordings`);
    await user.click(await screen.findByRole('button', { name: 'rejouer le canal 1' }));
    const retry = await screen.findByRole('button', { name: 'réessayer le téléchargement' });
    const fetched = () => calls.filter((c) => c.path.endsWith('/recordings/1')).length;
    expect(fetched()).toBe(1);
    fail = false;
    await user.click(retry);
    expect(await screen.findByRole('img', { name: 'écran du canal 1 sur root@prd-web-01' })).toBeInTheDocument();
    expect(fetched()).toBe(2);
  });
});
