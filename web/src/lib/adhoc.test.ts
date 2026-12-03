// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { accountsUnder, initialTargets, PARALLEL, plainText, startRun, tally, validCommand, type AdhocRun, type TargetRun } from './adhoc';

class Sock {
  static all: Sock[] = [];
  binaryType = 'blob';
  readyState = 0;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor() {
    Sock.all.push(this);
    queueMicrotask(() => {
      this.readyState = 1;
      this.onopen?.();
    });
  }
  send(d: string) {
    this.sent.push(d);
  }
  close() {
    this.readyState = 3;
    this.onclose?.();
  }
  say(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  out(s: string) {
    this.onmessage?.({ data: new TextEncoder().encode(s).buffer });
  }
  ticket(): string {
    return (JSON.parse(this.sent[0] ?? '{}') as { ticket?: string }).ticket ?? '';
  }
}

const flush = () => new Promise((r) => setTimeout(r, 0));

function run(n: number, refused: number[] = []): AdhocRun {
  return {
    id: 'r1',
    org_id: 'o',
    user_id: 'u',
    username: 'alice',
    command: 'uptime',
    redacted: false,
    created_at: '2026-11-19T00:00:00Z',
    targets_total: n,
    targets_refused: refused.length,
    targets_opened: 0,
    targets: Array.from({ length: n }, (_, i) => ({
      account_id: `c${String(i)}`,
      asset_name: `web-${String(i)}`,
      account_username: 'root',
      ...(refused.includes(i) ? { refused: 'command_policy' as const, policy_name: 'No reboot' } : {}),
    })),
  };
}

function harness(r: AdhocRun, skip: string[] = []) {
  Sock.all = [];
  let targets = initialTargets(r);
  const asked: string[][] = [];
  const runner = startRun(
    'o',
    r,
    (account, change) => {
      targets = targets.map((t) => (t.account === account ? change(t) : t));
    },
    {
      tickets: (_org, _run, ids) => {
        asked.push(ids);
        return Promise.resolve({ items: ids.filter((id) => !skip.includes(id)).map((id) => ({ account_id: id, ticket: `tk-${id}`, expires_at: '' })) });
      },
      socket: () => new Sock(),
    },
  );
  return { runner, asked, targets: () => targets };
}

describe('ad hoc commands', () => {
  it('shows output as plain text', () => {
    expect(plainText('\x1b[1;32mok\x1b[0m\r\nnext\x1b]0;title\x07\x07\r')).toBe('ok\nnext\n');
  });

  it('accepts a command of 1 to 4,096 bytes without NUL', () => {
    expect(validCommand('uptime')).toBe(true);
    expect(validCommand('   ')).toBe(false);
    expect(validCommand('a\0b')).toBe(false);
    expect(validCommand('é'.repeat(2049))).toBe(false); // 4,098 bytes
  });

  it('finds the accounts that may run a command under a folder, at any depth', () => {
    const acc = (id: string, actions: string[]) => ({ id, username: id, credential_type: 'password' as const, privileged: false, actions: actions as ('connect' | 'download')[] });
    const asset = (id: string, node: string | undefined, accounts: ReturnType<typeof acc>[]) => ({
      id,
      name: id,
      address: `${id}.lan`,
      platform: 'linux' as const,
      tags: [],
      ssh_port: 22,
      accounts,
      ...(node ? { node_id: node } : {}),
    });
    const t = {
      truncated: false,
      ssh_gateway: { port: 22 },
      nodes: [
        { id: 'p', name: 'prod' },
        { id: 'w', parent_id: 'p', name: 'web' },
      ],
      assets: [asset('web-1', 'w', [acc('a', ['connect']), acc('b', ['download'])]), asset('db-1', 'p', [acc('c', ['connect'])]), asset('lab', undefined, [acc('d', ['connect'])])],
    };
    expect(accountsUnder(t, 'p', '')).toEqual(['a', 'c']);
    expect(accountsUnder(t, 'w', '')).toEqual(['a']);
    expect(accountsUnder(t, '', '')).toEqual(['a', 'c', 'd']);
    expect(accountsUnder(t, '', 'DB')).toEqual(['c']);
  });

  it(`runs ${String(PARALLEL)} targets at a time, asking for tickets only when a place is free`, async () => {
    const h = harness(run(PARALLEL + 3, [1]));
    await flush();
    expect(h.asked).toHaveLength(1);
    expect(h.asked[0]).toHaveLength(PARALLEL);
    expect(h.asked[0]).not.toContain('c1'); // refused when the run was created
    expect(Sock.all).toHaveLength(PARALLEL);
    expect(Sock.all[0]?.ticket()).toBe('tk-c0');
    const first = Sock.all[0] as Sock;
    first.say({ type: 'ready', mode: 'exec', connection: 'conn-0' });
    first.out('up 3 days\r\n');
    first.say({ type: 'exit', status: 0, reason: 'command_ended' });
    first.close();
    await flush();
    await flush();
    expect(h.asked[1]).toEqual([`c${String(PARALLEL + 1)}`]);
    const t0 = h.targets()[0] as TargetRun;
    expect(t0.output).toBe('up 3 days\n');
    expect(t0.state).toEqual({ kind: 'done', status: 0, reason: 'command_ended', connection: 'conn-0' });
    expect(h.targets()[1]?.state).toEqual({ kind: 'refused', reason: 'command_policy', policy: 'No reboot' });
    // The rest end: refused by a policy at the gateway, failed, closed.
    for (const s of Sock.all.slice(1)) {
      s.say({ type: 'exit', status: 2, reason: 'command_ended' });
      s.close();
    }
    await flush();
    await flush();
    for (const s of Sock.all.slice(PARALLEL)) {
      s.say({ type: 'error', code: 'COMMAND_REFUSED', message: 'refused by the BastionOS policy "x"' });
      s.close();
    }
    await h.runner.done;
    expect(tally(h.targets())).toEqual({ ok: 1, failed: PARALLEL + 1, refused: 1, pending: 0 });
  });

  it('skips the targets that got no ticket and stops on demand', async () => {
    const h = harness(run(3), ['c1']);
    await flush();
    expect(h.targets()[1]?.state).toEqual({ kind: 'skipped' });
    h.runner.stop();
    await h.runner.done;
    expect(h.targets()[0]?.state).toEqual({ kind: 'stopped' });
    expect(Sock.all.every((s) => s.readyState === 3)).toBe(true);
  });
});
