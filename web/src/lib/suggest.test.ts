// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Terminal } from '@xterm/headless';
import { snapshot } from './screen';
import { afterPrompt, history, keepable, lineAt, suggest, typedLine } from './suggest';

function write(tm: Terminal, data: string): Promise<void> {
  return new Promise((resolve) => {
    tm.write(data, resolve);
  });
}

afterEach(() => {
  history.clear();
});

describe('suggestions while typing', () => {
  it('completes a command name from the common commands', () => {
    expect(suggest('mk')).toBe('dir ');
    expect(suggest('sys')).toBe('temctl ');
    expect(suggest('jo')).toBe('urnalctl ');
    // One character is too little; a whole name has nothing to add.
    expect(suggest('m')).toBe('');
    expect(suggest('ls')).toBe('');
    expect(suggest('vi')).toBe('');
    expect(suggest('')).toBe('');
    expect(suggest('   ')).toBe('');
    // Only where a command is expected.
    expect(suggest('sudo sys')).toBe('temctl ');
    expect(suggest('ps aux | gr')).toBe('ep ');
    expect(suggest('cd /tmp && mk')).toBe('dir ');
    expect(suggest('cat mk')).toBe('');
  });

  it('prefers the most recent line run that begins with the input', () => {
    history.remember('mkdir -p /opt/app');
    history.remember('systemctl status nginx');
    history.remember('systemctl restart nginx');
    expect(suggest('mk')).toBe('dir -p /opt/app');
    expect(suggest('systemctl s')).toBe('tatus nginx');
    expect(suggest('sys')).toBe('temctl restart nginx');
    // Run again, a line comes first.
    history.remember('systemctl status nginx');
    expect(suggest('sys')).toBe('temctl status nginx');
    expect(history.list()).toHaveLength(3);
  });

  it('never keeps a line that may hold a secret', () => {
    for (const l of [
      'export PGPASSWORD=hunter2',
      'mysql -u root -phunter2 shop',
      'curl https://bob:hunter2@example.org/',
      'vault login token=s.abc',
      'app --password hunter2',
      'curl -H "Authorization: Bearer abc"',
      'sshpass -p x ssh web-01',
      ' echo hidden by the leading space',
      '',
    ]) {
      expect(keepable(l), l).toBe(false);
      history.remember(l);
    }
    expect(history.list()).toEqual([]);
    expect(keepable('mkdir -p /opt/app')).toBe(true);
  });

  it('finds the prompt of a shell, not of psql', () => {
    expect(afterPrompt('bob@web-01:~$ mk')).toBe('mk');
    expect(afterPrompt('[root@web-01 ~]# ls -l')).toBe('ls -l');
    expect(afterPrompt('host% git st')).toBe('git st');
    expect(afterPrompt('~/src ❯ git')).toBe('git');
    expect(afterPrompt('shop=# sel')).toBeNull();
    expect(afterPrompt('Password: ')).toBeNull();
    expect(afterPrompt('mysql> sel')).toBeNull();
  });

  it('reads the line typed at the cursor from the screen', async () => {
    const tm = new Terminal({ cols: 20, rows: 4, allowProposedApi: true });
    await write(tm, 'bob@web:~$ mk');
    expect(typedLine(tm)).toBe('mk');
    // Wrapped over two rows.
    await write(tm, 'dir /opt/application');
    expect(typedLine(tm)).toBe('mkdir /opt/application');
    // Text after the cursor: the cursor moved back.
    await write(tm, '\x1b[3D');
    expect(typedLine(tm)).toBeNull();
    await write(tm, '\x1b[3C\r\nPassword: ');
    expect(typedLine(tm)).toBeNull();
    // A full-screen program.
    await write(tm, '\r\nbob@web:~$ vi\x1b[?1049h');
    expect(typedLine(tm)).toBeNull();
    await write(tm, '\x1b[?1049l');
    expect(typedLine(tm)).toBe('vi');
    tm.dispose();
  });

  it('reads back a whole line run after Enter', async () => {
    const tm = new Terminal({ cols: 20, rows: 6, allowProposedApi: true });
    await write(tm, 'bob@web:~$ mkdir /opt/application');
    const row = tm.buffer.active.baseY + tm.buffer.active.cursorY;
    await write(tm, '\r\nmkdir: done\r\nbob@web:~$ ');
    expect(lineAt(tm, row)).toBe('mkdir /opt/application');
    expect(lineAt(tm, row + 1)).toBeNull();
    tm.dispose();
  });

  it('draws the suggestion after the cursor, dimmed', async () => {
    const tm = new Terminal({ cols: 16, rows: 2, allowProposedApi: true });
    await write(tm, '$ mk');
    const [row] = snapshot(tm, { x: 4, y: 0 }, { x: 4, y: 0, text: 'dir /opt/application' });
    const runs = row ?? [];
    expect(runs.map((r) => r.text).join('')).toBe('$ mkdir /opt/app');
    expect(runs.find((r) => r.text === 'd')?.className).toBe('t-ghost t-cur');
    expect(runs.find((r) => r.text.startsWith('ir'))?.className).toBe('t-ghost');
    tm.dispose();
  });
});
