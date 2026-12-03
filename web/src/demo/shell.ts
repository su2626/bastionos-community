// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// A simulated Linux shell for the demo's web terminal. It only answers a
// handful of everyday commands from fixed text: nothing is executed and
// nothing leaves the browser.

const ESC = '\x1b';
const GREEN = `${ESC}[1;32m`;
const BLUE = `${ESC}[1;34m`;
const RED = `${ESC}[31m`;
const DIM = `${ESC}[2m`;
const OFF = `${ESC}[0m`;

export interface ShellTarget {
  host: string;
  address: string;
  user: string;
  privileged: boolean;
  os: 'debian' | 'rhel' | 'network';
}

/** Commands the demo's command policy refuses, as the gateway would. */
const DENIED: { re: RegExp; policy: string }[] = [
  { re: /\brm\s+-[a-z]*r[a-z]*f?\s+\/(\s|$)|\brm\s+-[a-z]*f[a-z]*r\s+\/(\s|$)/, policy: 'no-destructive-rm' },
  { re: /^(sudo\s+)?(shutdown|reboot|halt|poweroff|init\s+0)\b/, policy: 'production-no-reboot' },
  { re: /^(sudo\s+)?(mkfs|dd\s+if=)/, policy: 'no-disk-format' },
];

const FILES: Record<string, (t: ShellTarget) => string> = {
  '/etc/os-release': (t) =>
    t.os === 'rhel'
      ? 'NAME="Rocky Linux"\nVERSION="9.4 (Blue Onyx)"\nID="rocky"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'
      : 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nID=debian\n',
  '/etc/hostname': (t) => `${t.host}\n`,
  'README.md': (t) =>
    document.documentElement.lang === 'fr'
      ? `# ${t.host}\n\nServeur de démonstration BastionOS.\nRien de ce que vous tapez n'est exécuté : ce terminal est simulé dans votre navigateur.\n`
      : `# ${t.host}\n\nBastionOS demo server.\nNothing you type runs anywhere: this terminal is simulated in your browser.\n`,
  'deploy.sh': () => '#!/bin/sh\nset -eu\nsystemctl reload nginx\necho "deployed"\n',
  '/var/log/nginx/access.log': () => accessLines(6).join('\n') + '\n',
};

const HOME_LS = ['README.md', 'deploy.sh', 'releases', 'backups'];

let rnd = 7;
function next(n: number): number {
  rnd = (rnd * 1103515245 + 12345) % 2147483648;
  return rnd % n;
}

function accessLines(n: number): string[] {
  const paths = ['/', '/api/orders', '/api/orders/4182', '/health', '/static/app.js', '/login', '/api/stock?sku=PL-220'];
  const codes = [200, 200, 200, 200, 304, 201, 404];
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const d = new Date(Date.now() - (n - i) * 900);
    const ts = d.toUTCString().slice(5, 25).replace(' ', '/').replace(' ', '/').replace(' ', ':');
    out.push(`10.20.${String(10 + next(5))}.${String(20 + next(200))} - - [${ts} +0000] "GET ${paths[next(paths.length)] ?? '/'} HTTP/1.1" ${String(codes[next(codes.length)] ?? 200)} ${String(200 + next(9000))} "-" "Mozilla/5.0"`);
  }
  return out;
}

function uptime(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  return ` ${hh}:${mm}:${String(now.getSeconds()).padStart(2, '0')} up 41 days,  3:12,  1 user,  load average: 0.18, 0.22, 0.19`;
}

export class Shell {
  private line = '';
  private cursor = 0;
  private history: string[] = [];
  private hpos = 0;
  private cwd: string;
  private tail: number | undefined;
  private closed = false;

  constructor(
    private readonly t: ShellTarget,
    private readonly write: (s: string) => void,
    private readonly exit: (status: number) => void,
    private readonly onCommand: (cmd: string, denied: boolean) => void = () => undefined,
  ) {
    this.cwd = t.user === 'root' ? '/root' : `/home/${t.user}`;
  }

  /** The login banner and first prompt. */
  start(): void {
    const kernel = this.t.os === 'rhel' ? '5.14.0-427.el9.x86_64' : '6.1.0-27-amd64';
    this.write(
      `Linux ${this.t.host} ${kernel} #1 SMP x86_64\r\n\r\n` +
        `${DIM}${document.documentElement.lang === 'fr' ? 'Démo BastionOS : ce terminal est simulé dans votre navigateur. Essayez ls, cat README.md, top, tail -f /var/log/nginx/access.log ou sudo reboot.' : 'BastionOS demo: this terminal is simulated in your browser. Try ls, cat README.md, top, tail -f /var/log/nginx/access.log or sudo reboot.'}${OFF}\r\n\r\n` +
        `Last login: ${new Date(Date.now() - 86_400_000).toUTCString().replace(' GMT', '')} from 10.20.0.5\r\n`,
    );
    this.prompt();
  }

  private prompt(): void {
    const home = this.t.user === 'root' ? '/root' : `/home/${this.t.user}`;
    const where = this.cwd === home ? '~' : this.cwd.startsWith(home + '/') ? '~' + this.cwd.slice(home.length) : this.cwd;
    const sigil = this.t.user === 'root' ? '#' : '$';
    this.write(`${GREEN}${this.t.user}@${this.t.host}${OFF}:${BLUE}${where}${OFF}${sigil} `);
  }

  private redrawLine(): void {
    this.write(`\r${ESC}[K`);
    this.prompt();
    this.write(this.line);
    const back = this.line.length - this.cursor;
    if (back > 0) this.write(`${ESC}[${String(back)}D`);
  }

  /** Bytes typed in the terminal. */
  input(data: string): void {
    if (this.closed) return;
    if (this.tail !== undefined) {
      if (data.includes('\x03')) {
        window.clearInterval(this.tail);
        this.tail = undefined;
        this.write('^C\r\n');
        this.prompt();
      }
      return;
    }
    let i = 0;
    while (i < data.length) {
      const rest = data.slice(i);
      const seq = /^\x1b(\[[0-9;]*[A-Za-z~]|O[A-Z])/.exec(rest);
      if (seq) {
        this.escape(seq[0]);
        i += seq[0].length;
        continue;
      }
      const c = data[i] ?? '';
      i += 1;
      if (c === '\r' || c === '\n') {
        this.write('\r\n');
        const cmd = this.line;
        this.line = '';
        this.cursor = 0;
        this.run(cmd);
        if (this.busy()) return;
        this.prompt();
      } else if (c === '\x7f' || c === '\b') {
        if (this.cursor > 0) {
          this.line = this.line.slice(0, this.cursor - 1) + this.line.slice(this.cursor);
          this.cursor -= 1;
          this.redrawLine();
        }
      } else if (c === '\x03') {
        this.write('^C\r\n');
        this.line = '';
        this.cursor = 0;
        this.prompt();
      } else if (c === '\x04') {
        if (this.line === '') {
          this.write('logout\r\n');
          this.close(0);
          return;
        }
      } else if (c === '\x0c') {
        this.write(`${ESC}[H${ESC}[2J`);
        this.redrawLine();
      } else if (c === '\x15') {
        this.line = this.line.slice(this.cursor);
        this.cursor = 0;
        this.redrawLine();
      } else if (c === '\t') {
        this.complete();
      } else if (c >= ' ') {
        this.line = this.line.slice(0, this.cursor) + c + this.line.slice(this.cursor);
        this.cursor += 1;
        if (this.cursor === this.line.length) this.write(c);
        else this.redrawLine();
      }
    }
  }

  private escape(seq: string): void {
    const k = seq.slice(-1);
    if (k === 'A' || k === 'B') {
      if (this.history.length === 0) return;
      this.hpos = Math.max(0, Math.min(this.history.length, this.hpos + (k === 'A' ? -1 : 1)));
      this.line = this.history[this.hpos] ?? '';
      this.cursor = this.line.length;
      this.redrawLine();
    } else if (k === 'C' && this.cursor < this.line.length) {
      this.cursor += 1;
      this.write(`${ESC}[C`);
    } else if (k === 'D' && this.cursor > 0) {
      this.cursor -= 1;
      this.write(`${ESC}[D`);
    } else if (k === 'H') {
      this.cursor = 0;
      this.redrawLine();
    } else if (k === 'F') {
      this.cursor = this.line.length;
      this.redrawLine();
    }
  }

  private complete(): void {
    const words = this.line.split(' ');
    const last = words[words.length - 1] ?? '';
    if (!last) return;
    const pool = words.length === 1 ? COMMANDS : this.cwd.endsWith(this.t.user) || this.cwd === '/root' ? HOME_LS : [];
    const hits = pool.filter((w) => w.startsWith(last));
    if (hits.length !== 1) return;
    const add = (hits[0] ?? '').slice(last.length) + ' ';
    this.line += add;
    this.cursor = this.line.length;
    this.write(add);
  }

  private close(status: number): void {
    this.closed = true;
    if (this.tail !== undefined) window.clearInterval(this.tail);
    this.exit(status);
  }

  /** Whether the shell ended or a command still runs (tail -f). */
  private busy(): boolean {
    return this.closed || this.tail !== undefined;
  }

  /** Stops any running command, as when the connection closes. */
  dispose(): void {
    this.closed = true;
    if (this.tail !== undefined) window.clearInterval(this.tail);
  }

  private out(s: string): void {
    this.write(s.replace(/\n/g, '\r\n'));
  }

  private run(raw: string): void {
    const cmd = raw.trim();
    if (!cmd) return;
    this.history.push(cmd);
    this.hpos = this.history.length;
    const denied = DENIED.find((d) => d.re.test(cmd));
    this.onCommand(cmd, Boolean(denied));
    if (denied) {
      this.out(`${RED}command refused by the BastionOS policy "${denied.policy}"${OFF}\n`);
      return;
    }
    const sudo = cmd.startsWith('sudo ');
    const body = sudo ? cmd.slice(5).trim() : cmd;
    const [name = '', ...args] = body.split(/\s+/);
    if (sudo && !this.t.privileged && this.t.user !== 'root') {
      this.out(`${this.t.user} is not in the sudoers file.  This incident will be reported.\n`);
      return;
    }
    const user = sudo ? 'root' : this.t.user;
    switch (name) {
      case 'help':
        this.out(`Simulated commands: ${COMMANDS.join(', ')}.\nSome are refused by the demo's command policy (sudo reboot, rm -rf /).\n`);
        return;
      case 'ls': {
        const long = args.some((a) => a.startsWith('-') && a.includes('l'));
        const dir = args.find((a) => !a.startsWith('-')) ?? this.cwd;
        const items = dir === '/' ? ['bin', 'boot', 'dev', 'etc', 'home', 'opt', 'root', 'srv', 'tmp', 'usr', 'var'] : dir.startsWith('/var/log') ? ['auth.log', 'nginx', 'syslog'] : HOME_LS;
        if (!long) {
          this.out(items.map((f) => (/\./.test(f) ? f : `${BLUE}${f}${OFF}`)).join('  ') + '\n');
          return;
        }
        this.out(`total ${String(items.length * 4)}\n`);
        for (const f of items) {
          const isDir = !/\./.test(f);
          this.out(`${isDir ? 'drwxr-xr-x' : '-rw-r--r--'} 1 ${this.t.user} ${this.t.user} ${String(isDir ? 4096 : 300 + f.length * 37).padStart(5)} Nov 21 09:${String(10 + f.length)} ${isDir ? BLUE + f + OFF : f}\n`);
        }
        return;
      }
      case 'pwd':
        this.out(this.cwd + '\n');
        return;
      case 'cd': {
        const to = args[0];
        if (!to || to === '~') this.cwd = this.t.user === 'root' ? '/root' : `/home/${this.t.user}`;
        else if (to === '..') this.cwd = this.cwd.split('/').slice(0, -1).join('/') || '/';
        else if (to.startsWith('/')) this.cwd = to;
        else this.cwd = (this.cwd === '/' ? '' : this.cwd) + '/' + to.replace(/\/$/, '');
        return;
      }
      case 'whoami':
        this.out(user + '\n');
        return;
      case 'id':
        this.out(user === 'root' ? 'uid=0(root) gid=0(root) groups=0(root)\n' : `uid=1001(${user}) gid=1001(${user}) groups=1001(${user}),27(sudo),998(docker)\n`);
        return;
      case 'hostname':
        this.out(this.t.host + '\n');
        return;
      case 'uname':
        this.out(args.includes('-a') ? `Linux ${this.t.host} 6.1.0-27-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.115-1 x86_64 GNU/Linux\n` : 'Linux\n');
        return;
      case 'uptime':
        this.out(uptime() + '\n');
        return;
      case 'date':
        this.out(new Date().toString() + '\n');
        return;
      case 'echo':
        this.out(args.join(' ').replace(/^["']|["']$/g, '') + '\n');
        return;
      case 'ip':
        this.out(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: ens18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet ${this.t.address}/24 brd ${this.t.address.replace(/\.\d+$/, '.255')} scope global ens18\n`);
        return;
      case 'df':
        this.out('Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G   14G   24G  37% /\n/dev/sdb1       200G   87G  103G  46% /srv\ntmpfs           3.9G     0  3.9G   0% /dev/shm\n');
        return;
      case 'free':
        this.out('               total        used        free      shared  buff/cache   available\nMem:           7.8Gi       2.9Gi       1.1Gi        84Mi       3.8Gi       4.6Gi\nSwap:          2.0Gi          0B       2.0Gi\n');
        return;
      case 'ps':
      case 'top':
        this.out(
          (name === 'top' ? `top - ${uptime().trim()}\nTasks: 142 total,   1 running, 141 sleeping\n%Cpu(s):  3.1 us,  0.9 sy,  0.0 ni, 95.7 id\n\n` : '') +
            '  PID USER      %CPU %MEM COMMAND\n    1 root       0.0  0.1 /sbin/init\n  612 root       0.0  0.2 /usr/sbin/sshd -D\n  884 www-data   1.2  0.9 nginx: worker process\n  901 app        2.4  6.3 /opt/app/bin/server --port 8080\n 1204 postgres   0.3  2.1 postgres: walwriter\n 2210 ' +
            user.padEnd(9) +
            ' 0.0  0.0 -bash\n',
        );
        return;
      case 'systemctl':
        if (args[0] === 'status') {
          const unit = args[1] ?? 'nginx';
          this.out(`${GREEN}●${OFF} ${unit}.service - ${unit}\n     Loaded: loaded (/lib/systemd/system/${unit}.service; enabled)\n     Active: ${GREEN}active (running)${OFF} since ${new Date(Date.now() - 3_542_000_000).toUTCString()}\n   Main PID: 884\n`);
        } else if (!sudo && user !== 'root') {
          this.out('Failed: Interactive authentication required.\n');
        } else {
          this.out('');
        }
        return;
      case 'cat':
      case 'less':
      case 'more': {
        const f = args[0];
        if (!f) return;
        const key = f.startsWith('/') ? f : f.replace(/^\.\//, '');
        const file = FILES[key];
        if (file) this.out(file(this.t));
        else if (f === '/etc/shadow' && user !== 'root') this.out(`cat: ${f}: Permission denied\n`);
        else this.out(`cat: ${f}: No such file or directory\n`);
        return;
      }
      case 'tail':
        if (args.includes('-f')) {
          this.out(accessLines(4).join('\n') + '\n');
          this.tail = window.setInterval(() => {
            this.out(`${accessLines(1)[0] ?? ''}\n`);
          }, 1100);
          return;
        }
        this.out(accessLines(10).join('\n') + '\n');
        return;
      case 'history':
        this.out(this.history.map((h, n) => `${String(n + 1).padStart(5)}  ${h}`).join('\n') + '\n');
        return;
      case 'clear':
        this.write(`${ESC}[H${ESC}[2J`);
        return;
      case 'exit':
      case 'logout':
        this.write('logout\r\n');
        this.close(0);
        return;
      case 'vi':
      case 'vim':
      case 'nano':
        this.out(`${name}: editors are not part of this simulated terminal.\n`);
        return;
      default:
        this.out(`-bash: ${name}: command not found\n`);
    }
  }
}

const COMMANDS = ['help', 'ls', 'pwd', 'cd', 'whoami', 'id', 'hostname', 'uname', 'uptime', 'date', 'echo', 'ip', 'df', 'free', 'ps', 'top', 'systemctl', 'cat', 'tail', 'history', 'clear', 'exit', 'sudo'];

/** An asciicast v2 recording of a scripted session, for the replay screen. */
export function scriptedCast(t: ShellTarget, script: string[], startedAt: number): string {
  const events: [number, 'o', string][] = [];
  let clock = 0.2;
  const sh = new Shell(t, (s) => events.push([clock, 'o', s]), () => undefined);
  sh.start();
  for (const cmd of script) {
    clock += 1.4;
    for (const ch of cmd) {
      clock += 0.09 + ((ch.charCodeAt(0) * 7) % 10) / 100;
      sh.input(ch);
    }
    clock += 0.35;
    sh.input('\r');
  }
  sh.dispose();
  const header = { version: 2, width: 120, height: 32, timestamp: Math.floor(startedAt / 1000), env: { TERM: 'xterm-256color' } };
  return [JSON.stringify(header), ...events.map((e) => JSON.stringify([Number(e[0].toFixed(3)), e[1], e[2]]))].join('\n') + '\n';
}
