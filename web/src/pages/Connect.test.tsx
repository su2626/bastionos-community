// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';
import { history } from '../lib/suggest';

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
  closed = false;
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
    this.closed = true;
    this.readyState = 3;
  }
  /** The gateway sends a control message or terminal output. */
  control(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  output(s: string) {
    this.onmessage?.({ data: new TextEncoder().encode(s).buffer });
  }
  /** What the page typed, decoded. */
  typed(): string {
    const dec = new TextDecoder();
    return this.sent.filter((d) => typeof d !== 'string').map((d) => dec.decode(d)).join('');
  }
  controls(): unknown[] {
    return this.sent.filter((d) => typeof d === 'string').map((d) => JSON.parse(d) as unknown);
  }
}

function server(extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ...extra,
  ]);
}

const ticket = {
  ticket: 'tk-secret',
  account_id: '0193a9b0-0000-7000-8000-00000000d001',
  asset_name: 'web-01',
  account_username: 'root',
  expires_at: '2026-11-18T09:00:30Z',
};

let resized: (() => void) | undefined;

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  FakeSocket.all = [];
  resized = undefined;
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(cb: () => void) {
        resized = cb;
      }
      observe() {
        // The test calls the callback.
      }
      disconnect() {
        resized = undefined;
      }
    },
  );
});

afterEach(() => {
  history.clear();
  localStorage.clear();
  vi.unstubAllGlobals();
});

describe('web terminal page', () => {
  it('opens a terminal from the quick connect', async () => {
    const calls = server([on('POST', `${base}/terminal-tickets`, () => ({ status: 201, body: ticket }))]);
    const user = userEvent.setup();
    renderApp('/connect');
    const field = await screen.findByRole('textbox', { name: 'compte et asset' });
    await user.type(field, 'web-01{Enter}');
    expect(screen.getByText(/Écrivez compte@asset/)).toBeInTheDocument();
    await user.clear(field);
    await user.type(field, 'root@web-01{Enter}');

    expect(await screen.findByText('connexion…')).toBeInTheDocument();
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const ticketCall = calls.find((c) => c.method === 'POST');
    expect(ticketCall?.body).toEqual({ account: 'root', asset: 'web-01' });
    expect(ticketCall?.headers['X-CSRF-Token']).toBe('csrf-token-for-tests');
    const ws = FakeSocket.all[0] as FakeSocket;
    expect(ws.url).toBe(`ws://${window.location.host}/terminal/ws`);
    // The ticket goes in the first message, never in the URL.
    await waitFor(() => {
      expect(ws.controls()).toEqual([{ type: 'start', ticket: 'tk-secret', cols: 80, rows: 24 }]);
    });

    ws.control({ type: 'ready', asset: 'web-01', account: 'root' });
    expect(await screen.findByText('connecté à root@web-01')).toBeInTheDocument();
    ws.output('\x1b[32mroot@web-01\x1b[0m:~# ');
    const term = screen.getByRole('img', { name: 'terminal sur root@web-01' });
    await waitFor(() => {
      expect(term.textContent).toContain('root@web-01:~#');
    });
    expect(term.querySelector('.t-fg2')?.textContent).toBe('root@web-01');

    // Keys: characters through the input event, the rest encoded.
    const keys = screen.getByRole('textbox', { name: 'clavier du terminal sur root@web-01' });
    expect(keys).toHaveFocus();
    fireEvent.input(keys, { target: { value: 'ls' } });
    fireEvent.keyDown(keys, { key: 'Enter' });
    fireEvent.keyDown(keys, { key: 'c', ctrlKey: true });
    fireEvent.keyDown(keys, { key: 'ArrowUp' });
    // Application cursor mode, then a bracketed paste.
    ws.output('\x1b[?1h\x1b[?2004h');
    await waitFor(() => {
      expect(term.textContent).toContain('#');
    });
    fireEvent.keyDown(keys, { key: 'ArrowUp' });
    fireEvent.paste(keys, { clipboardData: { getData: () => 'echo a\necho b' } });
    await waitFor(() => {
      expect(ws.typed()).toBe('ls\r\x03\x1b[A\x1bOA\x1b[200~echo a\recho b\x1b[201~');
    });

    // The shell exits.
    ws.control({ type: 'exit', status: 0, reason: 'target_closed' });
    expect(await screen.findByText('session terminée (code 0)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'se reconnecter' }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(2);
    });
    expect(calls.filter((c) => c.method === 'POST')).toHaveLength(2);
  });

  it('suggests the rest of a command while typing, sent only when accepted', async () => {
    server([on('POST', `${base}/terminal-tickets`, () => ({ status: 201, body: ticket }))]);
    renderApp('/connect/root%40web-01');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const ws = FakeSocket.all[0] as FakeSocket;
    await waitFor(() => {
      expect(ws.controls()).toHaveLength(1);
    });
    ws.control({ type: 'ready', asset: 'web-01', account: 'root' });
    const keys = await screen.findByRole('textbox', { name: 'clavier du terminal sur root@web-01' });
    const term = screen.getByRole('img', { name: 'terminal sur root@web-01' });
    const ghost = () => Array.from(term.querySelectorAll('.t-ghost')).map((e) => e.textContent).join('');
    ws.output('root@web-01:~# ');

    // "mk" shows "dir" dimmed; nothing is sent until Tab.
    fireEvent.input(keys, { target: { value: 'm' } });
    fireEvent.input(keys, { target: { value: 'k' } });
    ws.output('mk');
    await waitFor(() => {
      expect(ghost()).toBe('dir ');
    });
    expect(ws.typed()).toBe('mk');
    // A character of the suggestion keeps it, before the echo too.
    fireEvent.input(keys, { target: { value: 'd' } });
    fireEvent.keyDown(keys, { key: 'Tab' });
    expect(ws.typed()).toBe('mkdir ');
    ws.output('dir ');
    await waitFor(() => {
      expect(ghost()).toBe('');
      expect(term.textContent).toContain('root@web-01:~# mkdir');
    });

    // Without a suggestion, Tab goes to the shell's own completion.
    fireEvent.input(keys, { target: { value: '/o' } });
    ws.output('/o');
    fireEvent.keyDown(keys, { key: 'Tab' });
    expect(ws.typed()).toBe('mkdir /o\t');
    ws.output('pt/');
    fireEvent.keyDown(keys, { key: 'Enter' });
    ws.output('\r\nroot@web-01:~# ');
    await waitFor(() => {
      expect(history.list()).toEqual(['mkdir /opt/']);
    });

    // The line run comes back first; Escape hides it, then Tab is the shell's.
    fireEvent.input(keys, { target: { value: 'mk' } });
    ws.output('mk');
    await waitFor(() => {
      expect(ghost()).toBe('dir /opt/');
    });
    fireEvent.keyDown(keys, { key: 'Escape' });
    await waitFor(() => {
      expect(ghost()).toBe('');
    });
    fireEvent.keyDown(keys, { key: 'Tab' });
    expect(ws.typed()).toBe('mkdir /o\t\rmk\t');
    fireEvent.keyDown(keys, { key: 'c', ctrlKey: true });
    ws.output('^C\r\nroot@web-01:~# ');

    // A password typed without echo is never kept.
    fireEvent.input(keys, { target: { value: 'sudo -k' } });
    ws.output('sudo -k');
    await waitFor(() => {
      expect(term.textContent).toContain('# sudo -k');
    });
    fireEvent.keyDown(keys, { key: 'Enter' });
    ws.output('\r\n[sudo] password for root: ');
    await waitFor(() => {
      expect(history.list()).toEqual(['sudo -k', 'mkdir /opt/']);
    });
    fireEvent.input(keys, { target: { value: 'hunter2' } });
    fireEvent.keyDown(keys, { key: 'Enter' });
    ws.output('\r\nroot@web-01:~# ');
    await waitFor(() => {
      expect(history.list()).toEqual(['sudo -k', 'mkdir /opt/']);
    });

    // Keys typed after Backspace and not echoed yet: no stale suggestion.
    fireEvent.input(keys, { target: { value: 'sys' } });
    ws.output('sys');
    await waitFor(() => {
      expect(ghost()).toBe('temctl ');
    });
    fireEvent.keyDown(keys, { key: 'Backspace' });
    fireEvent.input(keys, { target: { value: 'nc' } });
    ws.output('\b \b');
    await waitFor(() => {
      expect(term.textContent).toMatch(/# sy\s/);
    });
    expect(ghost()).toBe('');
    const before = ws.typed();
    fireEvent.keyDown(keys, { key: 'Tab' });
    expect(ws.typed()).toBe(before + '\t');
    ws.output('nc');
    fireEvent.keyDown(keys, { key: 'c', ctrlKey: true });
    ws.output('^C\r\nroot@web-01:~# ');

    // In a full-screen program, nothing is suggested.
    ws.output('vi\x1b[?1049h');
    fireEvent.input(keys, { target: { value: 'mk' } });
    ws.output('mk');
    await waitFor(() => {
      expect(term.textContent).toContain('mk');
    });
    expect(ghost()).toBe('');
  });

  it('suggests nothing when the user turned it off', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({
        status: 200,
        body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: false } }),
      })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
      on('POST', `${base}/terminal-tickets`, () => ({ status: 201, body: ticket })),
    ]);
    renderApp('/connect/root%40web-01');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const ws = FakeSocket.all[0] as FakeSocket;
    await waitFor(() => {
      expect(ws.controls()).toHaveLength(1);
    });
    ws.control({ type: 'ready', asset: 'web-01', account: 'root' });
    const keys = await screen.findByRole('textbox', { name: 'clavier du terminal sur root@web-01' });
    const term = screen.getByRole('img', { name: 'terminal sur root@web-01' });
    ws.output('root@web-01:~# ');
    fireEvent.input(keys, { target: { value: 'mk' } });
    ws.output('mk');
    await waitFor(() => {
      expect(term.textContent).toContain('# mk');
    });
    expect(term.querySelector('.t-ghost')).toBeNull();
    fireEvent.keyDown(keys, { key: 'Tab' });
    expect(ws.typed()).toBe('mk\t');
    fireEvent.keyDown(keys, { key: 'Enter' });
    ws.output('\r\nroot@web-01:~# ');
    expect(history.list()).toEqual([]);
  });

  it('says why a terminal is refused', async () => {
    server([
      on('POST', `${base}/terminal-tickets`, (c) =>
        (c.body as { asset: string }).asset === 'db-01'
          ? { status: 403, body: { type: 'about:blank', title: 'Forbidden', status: 403, code: 'ACCESS_DENIED' } }
          : { status: 201, body: ticket },
      ),
    ]);
    renderApp('/connect/root%40db-01');
    expect(await screen.findByText('Accès refusé.')).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);

    // The gateway refuses (host key changed), then a lost connection.
    renderApp('/connect/root%40web-01');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const ws = FakeSocket.all[0] as FakeSocket;
    ws.control({ type: 'error', code: 'HOST_KEY_MISMATCH', message: 'x' });
    expect(await screen.findByText(/La clé d’hôte de la cible a changé/)).toBeInTheDocument();
  });

  it('reports a connection lost and an administrator’s termination', async () => {
    server([on('POST', `${base}/terminal-tickets`, () => ({ status: 201, body: ticket }))]);
    const user = userEvent.setup();
    renderApp('/connect/root%40web-01');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    let ws = FakeSocket.all[0] as FakeSocket;
    await waitFor(() => {
      expect(ws.controls()).toHaveLength(1);
    });
    // The page is resized while the shell opens: the new size follows ready.
    const screenEl = screen.getByRole('textbox', { name: 'clavier du terminal sur root@web-01' }).closest('.webterm') as HTMLElement;
    Object.defineProperty(screenEl, 'clientWidth', { value: 812, configurable: true });
    Object.defineProperty(screenEl, 'clientHeight', { value: 425, configurable: true });
    const probe = screenEl.querySelector('.webterm-probe') as HTMLElement;
    probe.getBoundingClientRect = () => ({ width: 8 }) as DOMRect;
    act(() => {
      resized?.();
    });
    await waitFor(() => {
      expect(screenEl.querySelectorAll('.term-row').length).toBeGreaterThan(24);
    });
    ws.control({ type: 'ready' });
    expect(ws.controls().at(-1)).toEqual({ type: 'resize', cols: 101, rows: 25 });
    expect(await screen.findByText('connecté à root@web-01')).toBeInTheDocument();
    ws.onclose?.();
    expect(await screen.findByText('Connexion au terminal perdue.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'se reconnecter' }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(2);
    });
    expect(FakeSocket.all[0]?.closed).toBe(true);
    ws = FakeSocket.all[1] as FakeSocket;
    ws.control({ type: 'ready' });
    ws.control({ type: 'exit', reason: 'terminated' });
    expect(await screen.findByText('session terminée par un administrateur')).toBeInTheDocument();
    // A session ended because the control plane stayed unreachable says so.
    await user.click(screen.getByRole('button', { name: 'se reconnecter' }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(3);
    });
    ws = FakeSocket.all[2] as FakeSocket;
    ws.control({ type: 'ready' });
    ws.control({ type: 'exit', reason: 'control_plane_lost' });
    expect(await screen.findByText('BastionOS est resté injoignable trop longtemps : session terminée')).toBeInTheDocument();
  });
});
