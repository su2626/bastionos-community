// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { ApiError, api, type Schemas } from './http';

export type MyTargetAccount = Schemas['MyTargetAccount'];
/**
 * An asset the caller may open. On the terminal space, telnet holds the
 * accounts it may open by Telnet (ADR-0074), with telnetPort, and noSsh
 * marks an asset that offers Telnet and not SSH, by the protocols it
 * offers (not by what the caller may open).
 */
export type MyTargetAsset = Schemas['MyTargetAsset'] & {
  telnet?: MyTargetAccount[];
  telnetPort?: number;
  noSsh?: boolean;
  /** Every protocol the caller may open the asset by (GET /my-access), on the terminal space. */
  access?: Schemas['MyAccessProtocol'][];
};
export type MyTargets = Omit<Schemas['MyTargets'], 'assets'> & { assets: MyTargetAsset[] };

/**
 * What the caller may connect to in org, as the gateway would decide now:
 * by SSH, or by protocol.
 */
export function useMyTargets(org: string, protocol?: 'telnet') {
  return useQuery({
    queryKey: ['targets', org, protocol ?? 'ssh'],
    queryFn: ({ signal }) => api<MyTargets>('GET', `/orgs/${org}/my-targets${protocol ? `?protocol=${protocol}` : ''}`, undefined, signal),
    enabled: org !== '',
  });
}

/** The protocols the SQL workbench opens (lib/workbench.ts). */
const SQL_PROTOCOLS: readonly string[] = ['postgresql', 'mysql', 'sqlserver', 'oracle'];
/** The protocols a native client reaches with a connection token (lib/databases.ts). */
const TOKEN_PROTOCOLS: readonly string[] = ['postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'];

/** The protocol a mode opens on asset: ssh for files, the database's for SQL. */
export function protocolOf(asset: MyTargetAsset, mode: Mode | 'native'): string | undefined {
  switch (mode) {
    case 'ssh':
    case 'sftp':
      return 'ssh';
    case 'telnet':
    case 'rdp':
    case 'vnc':
    case 'web':
      return mode;
    case 'sql':
      return firstOf(asset, SQL_PROTOCOLS);
    case 'native':
      return firstOf(asset, TOKEN_PROTOCOLS);
  }
}

/** The first protocol of order that asset offers, in the order the ticket service prefers them. */
function firstOf(asset: MyTargetAsset, order: readonly string[]): string | undefined {
  return order.find((p) => asset.access?.some((x) => x.protocol === p));
}

/** The accounts of asset that mode opens with: Telnet's, SSH's, or those of the mode's protocol. */
export function accountsFor(asset: MyTargetAsset, mode: Mode | 'native'): MyTargetAccount[] {
  if (mode === 'telnet') return asset.telnet ?? [];
  if (mode === 'ssh' || mode === 'sftp') return asset.accounts;
  const order = mode === 'sql' ? SQL_PROTOCOLS : mode === 'native' ? TOKEN_PROTOCOLS : [mode];
  // An asset may serve several database protocols: keep each account once, in the service's order.
  const seen = new Set<string>();
  const out: MyTargetAccount[] = [];
  for (const p of order) {
    for (const c of asset.access?.find((x) => x.protocol === p)?.accounts ?? []) {
      if (!seen.has(c.id)) { seen.add(c.id); out.push(c); }
    }
  }
  return out;
}

/**
 * The ways the terminal space opens asset in one of its tabs, the main
 * one first: a shell and files, Telnet, a desktop, or the SQL workbench.
 * Each needs an account that allows it.
 */
export function modesOf(asset: MyTargetAsset): Mode[] {
  const all: Mode[] = ['ssh', 'sftp', 'telnet', 'rdp', 'vnc', 'web', 'sql'];
  return all.filter((m) => accountsFor(asset, m).some((c) => allows(c, m)));
}

/** Whether a native client may reach asset with a token: a database or a cluster. */
export function hasNative(asset: MyTargetAsset): boolean {
  return accountsFor(asset, 'native').some((c) => c.actions.includes('connect'));
}

/**
 * The terminal space's targets from GET /my-access: every asset the
 * caller may open, whatever the protocol, in its nodes. The SSH accounts
 * stay where the shell and the files look for them, the Telnet ones
 * beside (ADR-0074); offers tells, for a Telnet target, whether the asset
 * offers SSH as well (an SSH client then reaches it by SSH).
 */
export function fromAccess(all: Schemas['MyAccess'], offers?: MyTargets): MyTargets {
  const telnetOffers = new Map((offers?.assets ?? []).map((a) => [a.id, a.protocols]));
  const assets: MyTargetAsset[] = all.items.map((a) => {
    const ssh = a.access.find((p) => p.protocol === 'ssh');
    const tn = a.access.find((p) => p.protocol === 'telnet');
    const offered = telnetOffers.get(a.id);
    return {
      id: a.id,
      name: a.name,
      address: a.address,
      platform: a.platform,
      tags: a.tags,
      ...(a.node_id ? { node_id: a.node_id } : {}),
      ssh_port: ssh?.port ?? 22,
      protocols: a.access.map((p) => p.protocol),
      accounts: ssh?.accounts ?? [],
      access: a.access,
      ...(tn ? { telnet: tn.accounts, telnetPort: tn.port, noSsh: offered ? !offered.includes('ssh') : !ssh } : {}),
    };
  });
  return { assets, nodes: all.nodes, truncated: all.truncated, ssh_gateway: all.ssh_gateway };
}

/** Pages of GET /my-access read for the tree: 40 of 500, 20000 assets. */
const ACCESS_PAGES = 40;

/**
 * Everything the caller may open in org, every protocol, for the terminal
 * space's tree: read page after page, cut (truncated) past 20000 assets.
 */
export function useAllAccess(org: string) {
  return useQuery({
    queryKey: ['my-access', org, 'all'],
    queryFn: async ({ signal }) => {
      const read = (i: number) => api<Schemas['MyAccess']>('GET', `/orgs/${org}/my-access?offset=${String(i * 500)}&limit=500`, undefined, signal);
      let out = await read(0);
      for (let i = 1; i * 500 < out.total; i++) {
        if (i === ACCESS_PAGES) return { ...out, truncated: true };
        const page = await read(i);
        out = { ...out, items: [...out.items, ...page.items], truncated: out.truncated || page.truncated };
      }
      return out;
    },
    enabled: org !== '',
  });
}

/**
 * Whether the targets were refused because the caller is not a member of
 * org: an installation administrator manages organizations they do not
 * belong to, and has no access of their own there.
 */
export function notMember(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/**
 * How a session is opened: a shell, files, a shell by Telnet (ADR-0074),
 * a remote desktop (ADR-0067) or the SQL workbench (ADR-0073).
 */
export type Mode = 'ssh' | 'sftp' | 'telnet' | 'rdp' | 'vnc' | 'web' | 'sql';

/** Whether an account allows mode: a shell needs connect, files download or upload. */
export function allows(account: MyTargetAccount, mode: Mode | 'native'): boolean {
  return mode === 'sftp' ? account.actions.some((a) => a === 'download' || a === 'upload') : account.actions.includes('connect');
}

/** A word for a POSIX shell: as it is when it holds nothing special, else in single quotes. */
export function shellWord(s: string): string {
  return /^[A-Za-z0-9._-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`;
}

/**
 * The command a native SSH (or, for files, SFTP) client types to reach
 * account on asset through the gateway: the login carries the
 * organization, so that it is never ambiguous, and is quoted for the
 * shell, since account and asset names may hold any printable character.
 */
export function clientCommand(
  login: { user: string; account: string; asset: string; org: string },
  gateway: MyTargets['ssh_gateway'],
  consoleHost: string,
  mode: Mode = 'ssh',
): string {
  // sftp names the port -P; ssh, -p. A Telnet target is reached with ssh
  // too, when it offers no SSH (ADR-0074).
  const program = mode === 'sftp' ? 'sftp' : 'ssh';
  const port = gateway.port === 22 ? '' : ` ${mode === 'sftp' ? '-P' : '-p'} ${String(gateway.port)}`;
  const host = gateway.host ?? consoleHost;
  return `${program}${port} ${shellWord(`${login.user}#${login.account}@${login.asset}#${login.org}`)}@${shellWord(host)}`;
}

/** The account a direct button opens: the first one that allows mode. */
export function defaultAccount(asset: MyTargetAsset, mode: Mode | 'native'): MyTargetAccount | undefined {
  return accountsFor(asset, mode).find((c) => allows(c, mode));
}

export type TreeRow =
  | { kind: 'node'; id: string; name: string; depth: number; count: number; open: boolean }
  | { kind: 'asset'; id: string; asset: MyTargetAsset; depth: number };

/**
 * The visible rows of the tree: nodes (folders) first, by name, then the
 * assets, by name; a closed node hides what it holds. With a filter (a
 * case-insensitive part of the name or address), only matching assets and
 * the nodes above them are shown, all open. count is the number of assets
 * a node holds, at any depth, after the filter.
 */
export function treeRows(t: MyTargets, filter: string, closed: ReadonlySet<string>): TreeRow[] {
  const q = filter.trim().toLowerCase();
  const assets = q ? t.assets.filter((a) => a.name.toLowerCase().includes(q) || a.address.toLowerCase().includes(q)) : t.assets;
  const known = new Set(t.nodes.map((n) => n.id));
  // A node the list did not include (it cannot happen) puts its assets at the top.
  const parentOf = (id: string | undefined) => (id && known.has(id) ? id : '');
  const childNodes = new Map<string, MyTargets['nodes']>();
  for (const n of t.nodes) {
    const p = parentOf(n.parent_id);
    childNodes.set(p, [...(childNodes.get(p) ?? []), n]);
  }
  const childAssets = new Map<string, MyTargetAsset[]>();
  for (const a of assets) {
    const p = parentOf(a.node_id);
    childAssets.set(p, [...(childAssets.get(p) ?? []), a]);
  }
  const counts = new Map<string, number>();
  const count = (id: string, depth: number): number => {
    const known = counts.get(id);
    if (known !== undefined) return known;
    let n = childAssets.get(id)?.length ?? 0;
    if (depth < 64) for (const c of childNodes.get(id) ?? []) n += count(c.id, depth + 1);
    counts.set(id, n);
    return n;
  };
  const byName = <T extends { name: string }>(a: T, b: T) => a.name.localeCompare(b.name);
  const out: TreeRow[] = [];
  const walk = (id: string, depth: number) => {
    if (depth > 64) return;
    for (const n of [...(childNodes.get(id) ?? [])].sort(byName)) {
      const c = count(n.id, 0);
      if (c === 0 && q) continue;
      const open = q ? true : !closed.has(n.id);
      out.push({ kind: 'node', id: n.id, name: n.name, depth, count: c, open });
      if (open) walk(n.id, depth + 1);
    }
    for (const a of [...(childAssets.get(id) ?? [])].sort(byName)) out.push({ kind: 'asset', id: a.id, asset: a, depth });
  };
  walk('', 0);
  return out;
}

/**
 * The terminal space opening account@asset in a tab (by names, as a person
 * types them): a shell, files, a desktop or the workbench, view picking
 * the workbench's editor or graphical mode.
 */
export function terminalLink(asset: string, account: string, mode: Mode, view?: 'cli' | 'gui'): string {
  return `/terminal?${new URLSearchParams({ asset, account, ...(mode === 'ssh' ? {} : { mode }), ...(view ? { view } : {}) }).toString()}`;
}
