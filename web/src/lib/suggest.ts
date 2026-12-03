// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Terminal } from '@xterm/headless';

// Suggestions while typing in the web terminal (ADR-0041). The rest of a
// likely command line is drawn dimmed after the cursor; Tab, → or End
// types it, Escape hides it until the next line. Everything happens in
// the browser: a suggestion is only drawn, and what is accepted is sent as
// ordinary keystrokes, so the gateway's command policies, the audit and
// the recording see exactly what they would see if it were typed.
//
// The suggestions come from the lines this browser tab saw run (kept in
// memory only, never in browser storage nor on the server) and from a
// list of common commands. A line that looks like it holds a secret is
// never kept, nor one that starts with a space (the shells' own
// "ignorespace" convention), nor one the screen did not show (a password
// typed without echo).

/**
 * Common commands of Linux servers, most used first: the first one that
 * starts with what is typed is suggested ("mk" gives mkdir).
 */
export const COMMANDS: readonly string[] = [
  'ls', 'cd', 'cat', 'sudo', 'systemctl', 'journalctl', 'grep', 'tail', 'less', 'vim', 'vi', 'nano',
  'mkdir', 'cp', 'mv', 'rm', 'chmod', 'chown', 'find', 'df', 'du', 'free', 'top', 'htop', 'ps', 'kill',
  'pkill', 'docker', 'git', 'ip', 'ping', 'curl', 'wget', 'ssh', 'scp', 'rsync', 'tar', 'unzip', 'zip',
  'head', 'echo', 'export', 'env', 'history', 'clear', 'exit', 'whoami', 'hostname', 'uname', 'uptime',
  'date', 'touch', 'ln', 'pwd', 'which', 'man', 'apt', 'apt-get', 'dnf', 'yum', 'rpm', 'dpkg', 'apk',
  'service', 'netstat', 'ss', 'lsof', 'mount', 'umount', 'lsblk', 'fdisk', 'blkid', 'mkfs', 'fsck',
  'useradd', 'usermod', 'userdel', 'groupadd', 'passwd', 'id', 'groups', 'su', 'crontab', 'awk', 'sed',
  'sort', 'uniq', 'wc', 'cut', 'tr', 'xargs', 'tee', 'diff', 'file', 'stat', 'watch', 'nohup', 'screen',
  'tmux', 'dmesg', 'lscpu', 'lsmod', 'modprobe', 'sysctl', 'ulimit', 'reboot', 'shutdown', 'nslookup',
  'dig', 'host', 'traceroute', 'tcpdump', 'iptables', 'nft', 'firewall-cmd', 'ufw', 'openssl', 'gzip',
  'gunzip', 'base64', 'md5sum', 'sha256sum', 'kubectl', 'helm', 'podman', 'ansible', 'python3', 'pip',
  'node', 'npm', 'make', 'nginx', 'mysql', 'psql', 'redis-cli', 'hostnamectl', 'timedatectl', 'nmcli',
  'mkfifo', 'mktemp', 'readlink', 'realpath', 'basename', 'dirname', 'printenv', 'sleep', 'time',
];

/** Words after which a command name is expected. */
const LEADERS = new Set(['sudo', 'time', 'watch', 'nohup', 'xargs', 'exec', 'env', '|', '||', '&&', ';']);

/** At most this many lines are kept, most recent first. */
const HISTORY_SIZE = 300;
/** Longer lines are not kept. */
const LINE_MAX = 400;

/**
 * Lines that may carry a secret: never kept. The shell keeps its own
 * history on the server; this list only keeps the browser from holding
 * one more copy.
 */
const SECRET = [
  /(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|auth)\w*\s*[=:]/i,
  /(^|\s)--?(pass(word|wd|phrase)?|token|secret|api-?key)\b/i,
  /(^|\s)-p\S/, // mysql -psecret
  /:\/\/[^\s/@]+:[^\s/@]+@/, // user:password@ in a URL
  /\b(sshpass|htpasswd|chpasswd|bearer|authorization)\b/i,
];

/** Whether line may be kept to suggest later. */
export function keepable(line: string): boolean {
  if (!line.trim() || line.startsWith(' ') || line.length > LINE_MAX) return false;
  return !SECRET.some((re) => re.test(line));
}

/** The lines run in this browser tab, in memory only. */
const lines: string[] = [];

export const history = {
  /** Keeps a line that was run, unless it may hold a secret. */
  remember(line: string): void {
    const l = line.trimEnd();
    if (!keepable(l)) return;
    const i = lines.indexOf(l);
    if (i >= 0) lines.splice(i, 1);
    lines.unshift(l);
    if (lines.length > HISTORY_SIZE) lines.length = HISTORY_SIZE;
  },
  list(): readonly string[] {
    return lines;
  },
  clear(): void {
    lines.length = 0;
  },
};

/**
 * What would follow input: the rest of the most recent line that starts
 * with it, otherwise, when the last word is in the place of a command, the
 * rest of the first common command that starts with it, and a space.
 * Empty when there is nothing to suggest.
 */
export function suggest(input: string, past: readonly string[] = lines): string {
  if (!input.trim()) return '';
  for (const l of past) {
    if (l.length > input.length && l.startsWith(input)) return l.slice(input.length);
  }
  const m = /(?:^|\s)(\S+)$/.exec(input);
  const word = m?.[1];
  // A whole command name is left alone: "ls" is not the start of "lsblk".
  if (!word || word.length < 2 || COMMANDS.includes(word)) return '';
  const before = input.slice(0, input.length - word.length).trim().split(/\s+/).filter(Boolean);
  const prev = before.at(-1);
  if (prev !== undefined && !LEADERS.has(prev) && !/[|;&]$/.test(prev)) return '';
  const cmd = COMMANDS.find((c) => c.length > word.length && c.startsWith(word));
  return cmd ? cmd.slice(word.length) + ' ' : '';
}

/**
 * The end of a shell prompt: "$ ", "# ", "% " or "❯ ", not preceded by "="
 * (psql's "=# " is not a shell). The first one on the line is the prompt.
 */
const PROMPT = /(?<!=)[$#%❯] /u;

/** The text typed after the prompt of a logical line; null without a prompt. */
export function afterPrompt(text: string): string | null {
  const m = PROMPT.exec(text);
  return m ? text.slice(m.index + m[0].length) : null;
}

/** The text of the logical line that row belongs to, from its first row to row, up to column end. */
function logicalLine(term: Terminal, row: number, end: number): string {
  const buf = term.buffer.active;
  let start = row;
  while (start > 0 && buf.getLine(start)?.isWrapped) start--;
  let text = '';
  for (let r = start; r < row; r++) text += buf.getLine(r)?.translateToString(false) ?? '';
  return text + (buf.getLine(row)?.translateToString(false, 0, end) ?? '');
}

/**
 * The command line being typed at the cursor of term: the text between
 * the shell prompt and the cursor, or null when there is none to suggest
 * for: a full-screen program (alternate screen), text after the cursor,
 * no prompt on the line, or the view scrolled back.
 */
export function typedLine(term: Terminal): string | null {
  const buf = term.buffer.active;
  if (buf.type === 'alternate' || buf.viewportY !== buf.baseY) return null;
  const row = buf.baseY + buf.cursorY;
  const line = buf.getLine(row);
  if (!line) return null;
  // Nothing after the cursor, on this row and on the rows it wraps to.
  if (line.translateToString(true, buf.cursorX).trim()) return null;
  const next = buf.getLine(row + 1);
  if (next?.isWrapped && next.translateToString(true).trim()) return null;
  return afterPrompt(logicalLine(term, row, buf.cursorX));
}

/** The command line of the logical line that ends on row, whole; null without a prompt. */
export function lineAt(term: Terminal, row: number): string | null {
  const buf = term.buffer.active;
  let end = row;
  while (buf.getLine(end + 1)?.isWrapped) end++;
  const text = logicalLine(term, end, term.cols).trimEnd();
  const typed = afterPrompt(text + ' ');
  return typed === null ? null : typed.trimEnd();
}
