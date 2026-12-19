// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { api, type Schemas } from './http';
import type { Key } from './messages';

/*
 * The workspace's list (GET /my-access): every asset the caller may open,
 * whatever the protocol, each with its protocols and their accounts. One
 * page at a time, searched and filtered on the server, so that hundreds of
 * assets of each kind never load at once.
 */

export type MyAccess = Schemas['MyAccess'];
export type AccessAsset = Schemas['MyAccessAsset'];
export type AccessProtocol = Schemas['MyAccessProtocol'];
export type AccessAccount = Schemas['MyTargetAccount'];

export const ACCESS_PAGE = 50;

export interface AccessFilter {
  q: string;
  platforms: readonly string[];
  node: string;
  offset: number;
}

function accessQuery(f: AccessFilter, limit: number): string {
  const p = new URLSearchParams();
  if (f.q) p.set('q', f.q);
  for (const x of f.platforms) p.append('platform', x);
  if (f.node) p.set('node_id', f.node);
  if (f.offset) p.set('offset', String(f.offset));
  p.set('limit', String(limit));
  return p.toString();
}

export function useMyAccess(org: string, f: AccessFilter, limit = ACCESS_PAGE) {
  return useQuery({
    queryKey: ['my-access', org, f, limit],
    queryFn: ({ signal }) => api<MyAccess>('GET', `/orgs/${org}/my-access?${accessQuery(f, limit)}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: org !== '',
  });
}

/** The IDs of every asset the caller may open, by any protocol (for "no access for you"). */
export function useAccessibleIds(org: string, enabled = true) {
  return useQuery({
    queryKey: ['my-access', org, 'ids'],
    queryFn: async ({ signal }) => {
      const ids = new Set<string>();
      for (let offset = 0; offset <= 100000; offset += 500) {
        const page = await api<MyAccess>('GET', `/orgs/${org}/my-access?offset=${String(offset)}&limit=500`, undefined, signal);
        for (const a of page.items) ids.add(a.id);
        if (offset + 500 >= page.total) break;
      }
      return ids;
    },
    enabled: enabled && org !== '',
  });
}

/**
 * The kind of an asset, for its icon and its filter: its platform, as the
 * inventory knows them; an unknown one is a plain host.
 */
export const KINDS = [
  'linux',
  'windows',
  'unix',
  'macos',
  'network',
  'postgresql',
  'mysql',
  'mariadb',
  'clickhouse',
  'sqlserver',
  'oracle',
  'mongodb',
  'redis',
  'kubernetes',
] as const;
export type Kind = (typeof KINDS)[number] | 'host';

export function kindOf(platform: string): Kind {
  return (KINDS as readonly string[]).includes(platform) ? (platform as Kind) : 'host';
}

/** What a person calls each kind; network devices and plain hosts in their language. */
export function kindName(k: string, t: (key: Key) => string): string {
  switch (k) {
    case 'linux':
      return 'Linux';
    case 'windows':
      return 'Windows';
    case 'unix':
      return 'Unix';
    case 'macos':
      return 'macOS';
    case 'network':
      return t('work.kind.network');
    case 'postgresql':
      return 'PostgreSQL';
    case 'mysql':
      return 'MySQL';
    case 'mariadb':
      return 'MariaDB';
    case 'clickhouse':
      return 'ClickHouse';
    case 'sqlserver':
      return 'SQL Server';
    case 'oracle':
      return 'Oracle';
    case 'mongodb':
      return 'MongoDB';
    case 'redis':
      return 'Redis';
    case 'kubernetes':
      return 'Kubernetes';
  }
  return t('work.kind.host');
}

/**
 * One way to open an asset with an account: a shell, files, a desktop,
 * the SQL workbench, or a token for a native client. `to` opens it in a
 * tab of the terminal space, `href` in a browser tab of its own (a link
 * kept from before), `token` asks for a connection token here.
 */
export interface Opening {
  id: string;
  protocol: string;
  label: Key;
  primary: boolean;
  href?: string;
  to?: string;
  token?: boolean;
  /** A .rdp file for a native client (ADR-0109), asked for here. */
  rdpFile?: boolean;
  /** A program of the computer, opened by the BastionOS client (ADR-0130). */
  launch?: 'ssh' | 'sftp' | 'rdp' | 'vnc' | 'database';
}

const SQL = new Set(['postgresql', 'mysql', 'sqlserver', 'oracle']);
const TOKEN = new Set(['postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'kubernetes']);
/** The database protocols the BastionOS client opens (ADR-0130). */
const LAUNCH_DB = new Set(['postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver']);

/** The accounts of an asset, whatever the protocol, by username: each once. */
export function accountsOf(asset: AccessAsset): AccessAccount[] {
  const seen = new Map<string, AccessAccount>();
  for (const p of asset.access) for (const c of p.accounts) if (!seen.has(c.id)) seen.set(c.id, c);
  return [...seen.values()].sort((a, b) => a.username.localeCompare(b.username));
}

/** How long before its end the workspace shows when an access ends (ADR-0127). */
export const ENDS_SOON_MS = 7 * 24 * 3600 * 1000;

/**
 * When the account's access on the asset ends, if it ends within a week:
 * the latest end over its protocols, none when one of them never ends.
 */
export function endsSoon(asset: AccessAsset, accountId: string, now = Date.now()): string | undefined {
  let latest: string | undefined;
  for (const p of asset.access) {
    const c = p.accounts.find((x) => x.id === accountId);
    if (!c) continue;
    if (!c.ends_at) return undefined;
    if (!latest || Date.parse(c.ends_at) > Date.parse(latest)) latest = c.ends_at;
  }
  if (!latest) return undefined;
  const left = Date.parse(latest) - now;
  return left > 0 && left <= ENDS_SOON_MS ? latest : undefined;
}

/**
 * What the account may open on the asset, the main way first. With
 * launcher, also in the programs of the computer, through the BastionOS
 * client (ADR-0130).
 */
export function openings(asset: AccessAsset, accountId: string, launcher = false): Opening[] {
  const out: Opening[] = [];
  for (const p of asset.access) {
    const c = p.accounts.find((x) => x.id === accountId);
    if (!c) continue;
    const connect = c.actions.includes('connect');
    const files = c.actions.includes('download') || c.actions.includes('upload');
    const q = (mode?: string) =>
      `/terminal?${new URLSearchParams({ asset: asset.id, account: c.id, ...(mode ? { mode } : {}) }).toString()}`;
    switch (p.protocol) {
      case 'ssh':
        if (connect) out.push({ id: 'ssh', protocol: 'ssh', label: 'work.open.shell', primary: true, to: q() });
        if (files) out.push({ id: 'sftp', protocol: 'ssh', label: 'work.open.files', primary: !connect, to: q('sftp') });
        if (launcher && connect) out.push({ id: 'app-ssh', protocol: 'ssh', label: 'work.open.app.ssh', primary: false, launch: 'ssh' });
        if (launcher && files) out.push({ id: 'app-sftp', protocol: 'ssh', label: 'work.open.app.sftp', primary: false, launch: 'sftp' });
        break;
      case 'telnet':
        if (connect) out.push({ id: 'telnet', protocol: 'telnet', label: 'work.open.telnet', primary: true, to: q('telnet') });
        break;
      case 'rdp':
      case 'vnc':
        if (connect) out.push({ id: p.protocol, protocol: p.protocol, label: p.protocol === 'rdp' ? 'work.open.rdp' : 'work.open.vnc', primary: true, to: q(p.protocol) });
        if (connect && launcher)
          out.push({ id: `app-${p.protocol}`, protocol: p.protocol, label: 'work.open.app.rdp', primary: false, launch: p.protocol === 'rdp' ? 'rdp' : 'vnc' });
        else if (connect) out.push({ id: `${p.protocol}-file`, protocol: p.protocol, label: 'work.open.rdpFile', primary: false, rdpFile: true });
        break;
      case 'web':
        // The web interface in the isolated browser (ADR-0125).
        if (connect) out.push({ id: 'web', protocol: 'web', label: 'work.open.web', primary: true, to: q('web') });
        break;
      default:
        if (!connect) break;
        if (SQL.has(p.protocol)) out.push({ id: `sql-${p.protocol}`, protocol: p.protocol, label: 'work.open.sql', primary: true, to: q('sql') });
        if (TOKEN.has(p.protocol))
          out.push({ id: `token-${p.protocol}`, protocol: p.protocol, label: p.protocol === 'kubernetes' ? 'work.open.kube' : 'work.open.native',
            primary: !SQL.has(p.protocol), token: true });
        if (launcher && LAUNCH_DB.has(p.protocol))
          out.push({ id: `app-${p.protocol}`, protocol: p.protocol, label: 'work.open.app.db', primary: false, launch: 'database' });
    }
  }
  // One main way: the first.
  let seen = false;
  return out.map((o) => {
    const primary = o.primary && !seen;
    seen ||= primary;
    return { ...o, primary };
  });
}

/** The account a row opens with: the remembered one if it still holds, else the first that opens a session, else one that opens anything. */
export function defaultAccountOf(asset: AccessAsset, remembered?: string): AccessAccount | undefined {
  const all = accountsOf(asset);
  return (
    all.find((c) => c.id === remembered) ??
    all.find((c) => c.actions.includes('connect')) ??
    all.find((c) => openings(asset, c.id).length > 0) ??
    all[0]
  );
}

/*
 * Recent openings and favourites of the workspace, in this browser only:
 * each holds what it needs to be drawn and opened again without the page
 * it came from (the server decides again at each connection).
 */
export interface RecentOpening {
  asset: string;
  name: string;
  platform: string;
  account: string;
  username: string;
  opening: string; // Opening.id
  protocol: string;
  label: Key;
  href?: string;
  to?: string;
  at: number;
}

export interface Favorite {
  asset: string;
  name: string;
  platform: string;
}

function read<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Without storage it lasts for this page only.
  }
}

export function useStored<T>(key: string, fallback: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => read(key, fallback));
  return [
    v,
    (next: T) => {
      setV(next);
      write(key, next);
    },
  ];
}

export const MAX_RECENT_OPENINGS = 8;

export function useRecentOpenings(org: string) {
  const [recent, set] = useStored<RecentOpening[]>(`bastionos.work.recent.${org}`, []);
  const add = (r: Omit<RecentOpening, 'at'>) => {
    const rest = recent.filter((x) => !(x.asset === r.asset && x.account === r.account && x.opening === r.opening));
    set([{ ...r, at: Date.now() }, ...rest].slice(0, MAX_RECENT_OPENINGS));
  };
  return { recent, add };
}

export function useFavoriteAssets(org: string) {
  const [favs, set] = useStored<Favorite[]>(`bastionos.work.favorites.${org}`, []);
  const has = (id: string) => favs.some((f) => f.asset === id);
  const toggle = (f: Favorite) => {
    set(has(f.asset) ? favs.filter((x) => x.asset !== f.asset) : [...favs, f].slice(-50));
  };
  return { favs, has, toggle };
}

/** The account each asset opened with last, so that a row comes back with it. */
export function useLastAccounts(org: string) {
  const [last, set] = useStored<Record<string, string>>(`bastionos.work.accounts.${org}`, {});
  const remember = (asset: string, account: string) => {
    if (last[asset] === account) return;
    const entries = Object.entries({ ...last, [asset]: account });
    set(Object.fromEntries(entries.slice(-500)));
  };
  return { last, remember };
}
