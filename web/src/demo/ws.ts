// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The demo's gateways: window.WebSocket is replaced by an in-page object
// that speaks the web terminal's and the SQL workbench's protocols with the
// simulated shell and database. No socket is ever opened.

import * as D from './data';
import { demoState } from './server';
import { desktopFrame } from './desktop';
import { DemoFiles } from './files';
import { Shell } from './shell';
import { runSQL } from './sql';
import { uuid } from './synth';

type Listener = (ev: Event) => void;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class DemoSocket extends EventTarget {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  readonly CONNECTING = 0;
  readonly OPEN = 1;
  readonly CLOSING = 2;
  readonly CLOSED = 3;

  readyState = 0;
  binaryType: BinaryType = 'blob';
  /** The broadcast the terminal is in, '' for none. */
  private group = '';
  readonly url: string;
  readonly protocol = '';
  readonly extensions = '';
  readonly bufferedAmount = 0;
  onopen: Listener | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onerror: Listener | null = null;

  private shell: Shell | undefined;
  private files: DemoFiles | undefined;
  private connection: string | undefined;
  /** A desktop drawn here: redrawn at the size the view asks for. */
  private desktop: { mode: string; asset: string; account: string } | undefined;

  constructor(url: string | URL) {
    super();
    this.url = String(url);
    setTimeout(() => {
      if (this.readyState !== 0) return;
      this.readyState = 1;
      const ev = new Event('open');
      this.onopen?.(ev);
      this.dispatchEvent(ev);
    }, 80);
  }

  private emit(data: string | ArrayBuffer): void {
    if (this.readyState !== 1) return;
    const ev = new MessageEvent('message', { data });
    this.onmessage?.(ev);
    this.dispatchEvent(ev);
  }

  private text(m: unknown): void {
    this.emit(JSON.stringify(m));
  }

  private bytes(s: string): void {
    const b = encoder.encode(s);
    this.emit(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
  }

  send(data: string | ArrayBufferLike | Blob | ArrayBufferView): void {
    if (this.readyState !== 1) return;
    if (typeof data !== 'string') {
      const view = data instanceof ArrayBuffer ? new Uint8Array(data) : ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : undefined;
      if (!view) return;
      if (this.files) {
        this.files.binary(view);
        return;
      }
      const text = decoder.decode(view);
      if (this.desktop) {
        // The view changed size: the desktop follows, as guacd's does.
        const m = /(?:^|;)4\.size,\d+\.(\d+),\d+\.(\d+)(?:,|;)/.exec(text);
        if (m) this.paint(Number(m[1]), Number(m[2]));
        return;
      }
      this.shell?.input(text);
      return;
    }
    let m: Record<string, unknown>;
    try {
      m = JSON.parse(data) as Record<string, unknown>;
    } catch {
      return;
    }
    if (this.url.endsWith('/sql/ws')) this.sql(m);
    else this.terminal(m);
  }

  private terminal(m: Record<string, unknown>): void {
    const ticket = typeof m.ticket === 'string' ? m.ticket : '';
    if (ticket.startsWith('live|')) {
      this.watch(ticket.slice(5));
      return;
    }
    if (m.type === 'broadcast') {
      // The gateway marks the lines of a broadcast (ADR-0148).
      this.group = typeof m.group === 'string' ? m.group : '';
      return;
    }
    if (this.files?.request(m)) return;
    if (m.type !== 'start') return;
    const [, asset = '', account = '', privileged = 'false', mode = 'ssh'] = (typeof m.ticket === 'string' ? m.ticket : '').split('|').map(decodeURIComponent);
    if (mode === 'rdp' || mode === 'vnc') {
      this.connection = this.open(asset, account, mode);
      this.desktop = { mode, asset, account };
      const width = typeof m.width === 'number' ? m.width : 1280;
      const height = typeof m.height === 'number' ? m.height : 800;
      setTimeout(() => {
        this.text({ type: 'ready', asset, account, connection: this.connection, recorded: true, mode, actions: ['connect', 'upload', 'download'] });
        setTimeout(() => { this.paint(width, height); }, 120);
      }, 500);
      return;
    }
    if (mode === 'sftp') {
      const user = account.replace(/^.*\\/, '');
      const home = user === 'root' ? '/root' : `/home/${user}`;
      this.connection = this.open(asset, account, mode);
      setTimeout(() => {
        this.files = new DemoFiles(home, (x) => { this.text(x); }, (b) => { this.emit(b); });
        this.text({ type: 'ready', asset, account, connection: this.connection, recorded: false, mode, home, link: this.files.link, actions: ['connect', 'upload', 'download'] });
      }, 450);
      return;
    }
    if (mode !== 'ssh' && mode !== 'telnet') {
      setTimeout(() => { this.text({ type: 'error', code: 'DEMO_UNAVAILABLE', message: 'Not simulated in the demo' }); }, 300);
      return;
    }
    this.connection = this.open(asset, account, mode);
    setTimeout(() => {
      this.text({ type: 'ready', asset, account, connection: this.connection, recorded: true, mode });
      this.shell = new Shell(
        D.shellTarget(asset, account, privileged === 'true'),
        (s) => { this.bytes(s); },
        (status) => {
          this.text({ type: 'exit', status, reason: 'target_closed' });
          this.end();
          setTimeout(() => { this.close(); }, 50);
        },
        (cmd, denied) => { this.record(cmd, denied); },
      );
      this.shell.start();
    }, 450);
  }

  /** Sends the desktop's picture, as binary messages of instructions. */
  private paint(width: number, height: number): void {
    if (!this.desktop) return;
    const { mode, asset, account } = this.desktop;
    for (const i of desktopFrame(mode, asset, account, width, height)) this.bytes(i);
  }

  /** A live view: another member's session, typed as it goes. */
  private watch(connection: string): void {
    const c = demoState.connections.find((x) => x.id === connection);
    if (!c || c.status !== 'active' || !['ssh', 'telnet'].includes(c.protocol)) {
      setTimeout(() => {
        this.text({ type: 'error', code: 'DEMO_UNAVAILABLE', message: 'Only SSH sessions are simulated in the demo' });
      }, 300);
      return;
    }
    const script = [...(c._script?.length ? c._script : ['uptime']), 'df -h', 'tail -n 5 /var/log/nginx/access.log', 'free -h', 'ps aux'];
    setTimeout(() => {
      this.text({ type: 'ready', channel: 1, cols: 120, rows: 32 });
      const sh = new Shell(D.shellTarget(c.asset_name, c.account_username, c._privileged), (s) => {
        this.bytes(s);
      }, () => undefined);
      this.shell = undefined;
      sh.start();
      let i = 0;
      let k = 0;
      const tick = () => {
        if (this.readyState !== 1) {
          sh.dispose();
          return;
        }
        const cmd = script[i % script.length] ?? '';
        if (k < cmd.length) {
          sh.input(cmd[k] ?? '');
          k += 1;
          setTimeout(tick, 90 + Math.random() * 140);
        } else {
          sh.input('\r');
          i += 1;
          k = 0;
          setTimeout(tick, 2200 + Math.random() * 1800);
        }
      };
      setTimeout(tick, 1200);
    }, 400);
  }

  /** A connection in the sessions list while the terminal is open. */
  private open(asset: string, account: string, protocol: string): string {
    const a = D.assets.find((x) => x.name === asset);
    const acc = D.accounts.find((x) => x.asset_name === asset && x.username === account);
    const base = D.connections[0]!;
    const c = {
      ...base,
      id: uuid(),
      user_id: D.me.id,
      username: D.me.username,
      asset_id: a?.id ?? base.asset_id,
      asset_name: asset,
      account_id: acc?.id ?? base.account_id,
      account_username: account,
      protocol,
      gateway: 'ssh-gateway',
      client_address: '10.20.0.50',
      status: 'active' as const,
      authorized_at: D.iso(Date.now()),
      started_at: D.iso(Date.now()),
      expires_at: D.iso(Date.now() + 8 * 3_600_000),
      last_seen_at: D.iso(Date.now()),
      _script: [] as string[],
      _privileged: acc?.privileged ?? false,
    };
    demoState.connections.unshift(c);
    return c.id;
  }

  private record(cmd: string, denied: boolean): void {
    const c = demoState.connections.find((x) => x.id === this.connection);
    if (!c) return;
    c._script?.push(cmd);
    const a = D.assets.find((x) => x.id === c.asset_id);
    D.commands.unshift({
      id: uuid(),
      connection_id: c.id,
      channel: 1,
      source: 'terminal',
      command: cmd,
      redacted: false,
      truncated: false,
      ...(denied ? {} : { exit_status: 0 }),
      started_at: D.iso(Date.now()),
      ended_at: D.iso(Date.now() + 200),
      ...(this.group ? { broadcast: this.group } : {}),
      ...(denied ? { policy: { id: D.policyDenyRebootId, name: 'production-no-reboot', version: 2, action: 'deny' } } : {}),
      user_id: D.me.id,
      username: D.me.username,
      user_display_name: D.me.display_name,
      asset_id: c.asset_id,
      asset_name: c.asset_name,
      asset_address: a?.address ?? '',
      account_id: c.account_id,
      account_username: c.account_username,
      protocol: c.protocol,
    });
  }

  private end(): void {
    const i = demoState.connections.findIndex((x) => x.id === this.connection);
    const c = demoState.connections[i];
    if (c && c.status === 'active') demoState.connections[i] = { ...c, status: 'closed', ended_at: D.iso(Date.now()) };
  }

  private sql(m: Record<string, unknown>): void {
    if (m.type === 'open') {
      const [, asset = ''] = (typeof m.ticket === 'string' ? m.ticket : '').split('|').map(decodeURIComponent);
      const a = D.assets.find((x) => x.name === asset);
      if (a && a.platform !== 'postgresql') {
        setTimeout(() => { this.text({ type: 'error', id: 0, code: 'DEMO_UNAVAILABLE', message: 'Only the PostgreSQL databases are simulated in the demo' }); }, 300);
        return;
      }
      setTimeout(() => { this.text({ type: 'ready', protocol: 'postgresql' }); }, 400);
      return;
    }
    if (m.type === 'query') {
      const id = Number(m.id);
      const t0 = 4 + Math.round(Math.random() * 20);
      setTimeout(() => {
        try {
          const statements = (typeof m.sql === 'string' ? m.sql : '')
            .split(/;\s*(?=\S)/)
            .filter((s) => s.trim());
          this.text({ type: 'result', id, results: statements.map(runSQL), elapsed_ms: t0 });
        } catch (e) {
          this.text({ type: 'error', id, code: 'QUERY_FAILED', message: e instanceof Error ? e.message : String(e), elapsed_ms: t0 });
        }
      }, 120 + t0);
      return;
    }
    if (m.type === 'export') {
      setTimeout(() => { this.text({ type: 'error', id: Number(m.id), code: 'DEMO_UNAVAILABLE', message: 'Exports are not part of the demo' }); }, 200);
    }
  }

  close(): void {
    if (this.readyState >= 2) return;
    this.shell?.dispose();
    this.files?.dispose();
    this.end();
    this.readyState = 3;
    const ev = new CloseEvent('close', { code: 1000, wasClean: true });
    setTimeout(() => {
      this.onclose?.(ev);
      this.dispatchEvent(ev);
    }, 0);
  }
}

/** Replaces window.WebSocket by the in-page gateways. */
export function installWebSocket(): void {
  (window as unknown as { WebSocket: unknown }).WebSocket = DemoSocket;
}
