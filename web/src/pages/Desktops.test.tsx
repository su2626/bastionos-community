// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;

/** A WebSocket to a fake gateway: it records what the page sends. */
class FakeSocket {
  static all: FakeSocket[] = [];
  static readonly OPEN = 1;
  readonly url: string;
  readyState = 0;
  binaryType = 'blob';
  sent: (string | Uint8Array)[] = [];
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
    this.sent.push(data);
  }
  close() {
    this.readyState = 3;
  }
  control(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  guac(s: string) {
    this.onmessage?.({ data: new TextEncoder().encode(s).buffer });
  }
  /** The Guacamole instructions the page sent, decoded. */
  instructions(): string {
    const dec = new TextDecoder();
    return this.sent.filter((d) => typeof d !== 'string').map((d) => dec.decode(d)).join('');
  }
  controls(): unknown[] {
    return this.sent.filter((d) => typeof d === 'string').map((d) => JSON.parse(d) as unknown);
  }
}

const targets = (protocol: 'rdp' | 'vnc') => ({
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets:
    protocol === 'rdp'
      ? [
          {
            id: 'a-win',
            name: 'win-01',
            address: '10.0.0.2',
            platform: 'windows',
            tags: [],
            ssh_port: 3389,
            accounts: [
              { id: 'c-adm', username: 'Administrator', credential_type: 'password', protocols: ['rdp'], actions: ['connect', 'upload'], privileged: true },
              { id: 'c-files', username: 'files', credential_type: 'password', protocols: ['rdp'], actions: ['download'], privileged: false },
            ],
          },
        ]
      : [
          {
            id: 'a-mac',
            name: 'mac-01',
            address: '10.0.0.3',
            platform: 'macos',
            tags: [],
            ssh_port: 5900,
            accounts: [{ id: 'c-view', username: 'viewer', credential_type: 'password', protocols: ['vnc'], actions: ['connect'], privileged: false }],
          },
        ],
});

function server(extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', `${base}/my-targets?protocol=rdp`, () => ({ status: 200, body: targets('rdp') })),
    on('GET', `${base}/my-targets?protocol=vnc`, () => ({ status: 200, body: targets('vnc') })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  FakeSocket.all = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {
        // Sizes are not followed in these tests.
      }
      disconnect() {
        // Nothing to stop.
      }
    },
  );
  // jsdom draws nothing: Guacamole's layers get a 2D context that does nothing.
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(
    () =>
      new Proxy(
        {},
        {
          get: (_, k) => (k === 'canvas' ? document.createElement('canvas') : () => undefined),
        },
      ) as unknown as CanvasRenderingContext2D,
  );
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('remote desktops', () => {
  it('lists the RDP and VNC accounts that allow connections, each opening in a tab', async () => {
    server();
    renderApp('/desktops');
    const rdp = await screen.findByRole('link', { name: 'Ouvrir le bureau de Administrator sur win-01' });
    expect(rdp).toHaveAttribute('href', '/terminal?asset=win-01&account=Administrator&mode=rdp');
    expect(rdp).toHaveAttribute('target', '_blank');
    expect(screen.getByRole('link', { name: 'Ouvrir le bureau de viewer sur mac-01' })).toHaveAttribute(
      'href',
      '/terminal?asset=mac-01&account=viewer&mode=vnc',
    );
    expect(screen.queryByText('files')).toBeNull();
    expect(screen.getByText('RDP')).toBeInTheDocument();
    expect(screen.getByText('3389')).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'Filtrer les bureaux' }), 'mac');
    expect(screen.queryByText('win-01')).toBeNull();
  });

  it('opens a desktop with a ticket, sends its size, keys and clipboard, and shows its end', async () => {
    const calls = server([
      on('POST', `${base}/terminal-tickets`, () => ({
        status: 201,
        body: { ticket: 'tk-desk', account_id: 'c-adm', asset_name: 'win-01', account_username: 'Administrator', mode: 'rdp', expires_at: '2026-11-20T09:00:30Z' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/desktops/open?mode=rdp&asset=win-01&account=Administrator');
    expect(await screen.findByText('Connexion…')).toBeInTheDocument();
    await waitFor(() => { expect(FakeSocket.all[0]?.controls().length).toBe(1); });
    const ws = FakeSocket.all[0];
    if (!ws) throw new Error('no socket');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ account: 'Administrator', asset: 'win-01', mode: 'rdp' });
    expect(ws.url).toMatch(/\/terminal\/ws$/);
    const start = ws.controls()[0] as { type: string; ticket: string; width: number; height: number };
    expect(start).toMatchObject({ type: 'start', ticket: 'tk-desk' });
    expect(start.width).toBeGreaterThanOrEqual(64);

    act(() => {
      ws.control({ type: 'ready', mode: 'rdp', asset: 'win-01', account: 'Administrator', connection: 'c1', recorded: true, actions: ['connect', 'upload'] });
      ws.guac('4.size,1.0,4.1024,3.768;4.sync,3.100;');
    });
    expect(await screen.findByText('enregistrée')).toBeInTheDocument();
    // The client answers the sync.
    await waitFor(() => { expect(ws.instructions()).toContain('4.sync,3.100;'); });

    await user.click(screen.getByRole('button', { name: 'Ctrl+Alt+Suppr' }));
    expect(ws.instructions()).toContain('3.key,5.65507,1.1;3.key,5.65513,1.1;3.key,5.65535,1.1;3.key,5.65535,1.0;3.key,5.65513,1.0;3.key,5.65507,1.0;');

    // A key held (here Shift) when the focus leaves the desktop is released there.
    await user.click(screen.getByRole('application'));
    await user.keyboard('{Shift>}');
    await waitFor(() => { expect(ws.instructions()).toContain('3.key,5.65505,1.1;'); });
    expect(ws.instructions()).not.toContain('3.key,5.65505,1.0;');
    act(() => { screen.getByRole('application').blur(); });
    expect(ws.instructions()).toContain('3.key,5.65505,1.0;');
    await user.keyboard('{/Shift}');

    // Upload only: text goes to the desktop, nothing comes back.
    await user.click(screen.getByRole('button', { name: 'Presse-papiers' }));
    expect(screen.queryByText('Copié sur le bureau')).toBeNull();
    await user.type(screen.getByRole('textbox', { name: 'Vers le bureau' }), 'bonjour');
    await user.click(screen.getByRole('button', { name: 'Envoyer' }));
    expect(ws.instructions()).toMatch(/9\.clipboard,1\.\d,10\.text\/plain;4\.blob,1\.\d,12\.Ym9uam91cg==;3\.end,1\.\d;/);

    act(() => { ws.control({ type: 'exit', reason: 'terminated' }); });
    expect(await screen.findByText('Session terminée par un administrateur.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Se reconnecter' })).toBeInTheDocument();
  });

  it('says why a desktop is refused', async () => {
    server([on('POST', `${base}/terminal-tickets`, () => ({ status: 403, body: { code: 'ACCESS_DENIED', title: 'Access denied', status: 403 } }))]);
    renderApp('/desktops/open?mode=vnc&asset=mac-01&account=viewer');
    expect(await screen.findByRole('button', { name: 'Se reconnecter' })).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it.each([
    ['rdp', 'Server refused connection (wrong security type?)', '519', /^Windows a refusé ce compte\. .*DOMAINE\\utilisateur.*Bureau à distance\.$/],
    ['rdp', 'Authentication failure (invalid credentials?)', '769', /^Windows a refusé ce compte\./],
    ['vnc', 'Authentication failure', '769', /^La machine a refusé ce compte/],
    ['rdp', 'Insufficient privileges.', '771', /^Ce compte n’a pas le droit d’ouvrir une session à distance/],
    ['vnc', 'Too many clients', '519', /^Le bureau a refusé la connexion : Too many clients$/],
  ])('says what to check when the target refuses (%s, %s)', async (mode, message, status, text) => {
    server([
      on('POST', `${base}/terminal-tickets`, () => ({
        status: 201,
        body: { ticket: 'tk-desk', account_id: 'c-adm', asset_name: 'win-01', account_username: 'bob', mode, expires_at: '2026-11-20T09:00:30Z' },
      })),
    ]);
    renderApp(`/desktops/open?mode=${mode}&asset=win-01&account=bob`);
    await waitFor(() => { expect(FakeSocket.all[0]?.controls().length).toBe(1); });
    const ws = FakeSocket.all[0];
    if (!ws) throw new Error('no socket');
    act(() => {
      ws.control({ type: 'ready', mode, asset: 'win-01', account: 'bob', connection: 'c1', recorded: true, actions: ['connect'] });
      ws.guac(`5.error,${String(message.length)}.${message},3.${status};`);
      ws.control({ type: 'exit', reason: 'target_refused' });
    });
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it('refuses a link that names no desktop', async () => {
    server();
    renderApp('/desktops/open?mode=ssh&asset=web-01&account=root');
    expect(await screen.findByText('Ce lien ne désigne pas un bureau à distance.')).toBeInTheDocument();
  });
});
