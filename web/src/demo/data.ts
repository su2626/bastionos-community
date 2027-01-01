// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Fictitious data of the demo: a small company's infrastructure. Every
// name, address and person here is invented; addresses are private ranges.

import { scriptedCast, type ShellTarget } from './shell';
import platformsJSON from './platforms.json';

export const platforms = platformsJSON;

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const now = Date.now();
export const iso = (ms: number) => new Date(ms).toISOString();
const created = iso(now - 120 * DAY);

let n = 0;
function id(prefix: string): string {
  n += 1;
  return `${prefix}-de00-4000-8000-${n.toString(16).padStart(12, '0')}`;
}

export const SYSTEM_ORG = '00000000-de00-4000-8000-000000000001';
export const ORG = '00000000-de00-4000-8000-000000000002';

export const orgs = [
  { id: SYSTEM_ORG, slug: 'system', display_name: 'Installation', is_system: true, status: 'active', session_watermark: false, created_at: created, updated_at: created },
  { id: ORG, slug: 'demo', display_name: 'Demo Corp', is_system: false, status: 'active', session_watermark: true, guest_shares: 'control', created_at: created, updated_at: created },
];

function user(username: string, display: string, extra: Record<string, unknown> = {}) {
  return { id: id('0000aaaa'), username, display_name: display, email: `${username}@demo.invalid`, status: 'active', created_at: created, updated_at: created, ...extra };
}

export const users = [
  user('c.roux', 'Camille Roux'),
  user('l.moreau', 'Lucas Moreau'),
  user('e.bernard', 'Emma Bernard'),
  user('n.girard', 'Noah Girard'),
  user('l.fontaine', 'Léa Fontaine', { external: true }),
  user('h.keller', 'Hugo Keller'),
  user('s.meier', 'Sarah Meier'),
  user('svc-ansible', 'Ansible (service)'),
];
export const me = users[0]!;

function group(name: string, description: string) {
  return { id: id('0000bbbb'), org_id: ORG, name, description, status: 'active', created_at: created, updated_at: created };
}
export const groups = [
  group('ops-linux', 'Linux system administrators'),
  group('dba', 'Database administrators'),
  group('windows-admins', 'Windows and Active Directory'),
  group('network', 'Network team'),
  group('contractors', 'External contractors, office hours only'),
];
export const groupMembers: Record<string, string[]> = {
  [groups[0]!.id]: [users[0]!.id, users[1]!.id, users[5]!.id],
  [groups[1]!.id]: [users[2]!.id, users[0]!.id],
  [groups[2]!.id]: [users[3]!.id],
  [groups[3]!.id]: [users[6]!.id],
  [groups[4]!.id]: [users[4]!.id],
};

type Party = { kind: string; id?: string; name?: string };
const person = (i: number): Party => ({ kind: 'user', id: users[i]!.id, name: users[i]!.username });
const team = (i: number): Party => ({ kind: 'group', id: groups[i]!.id, name: groups[i]!.name });
const link = (supervisor: Party, target: Party, days: number) => ({ id: id('0000cccc'), org_id: ORG, supervisor, target, created_at: iso(now - days * DAY) });
export const supervisionLinks = [
  link(person(2), team(1), 90),
  link(person(2), team(0), 90),
  link(person(3), team(2), 61),
  link(person(6), team(3), 40),
  link(person(1), team(4), 12),
  link(person(0), { kind: 'organization' }, 118),
];

function node(name: string, parent?: string) {
  return { id: id('0000cccc'), org_id: ORG, name, ...(parent ? { parent_id: parent } : {}), created_at: created, updated_at: created };
}
const nProd = node('Production');
const nWeb = node('Web', nProd.id);
const nDb = node('Databases', nProd.id);
const nWin = node('Windows');
const nNet = node('Network');
const nK8s = node('Kubernetes');
const nStaging = node('Staging');
export const nodes = [nProd, nWeb, nDb, nWin, nNet, nK8s, nStaging];

interface AssetSeed {
  name: string;
  address: string;
  platform: string;
  node: string;
  tags: string[];
  description: string;
  accounts: [username: string, privileged: boolean, type?: string][];
  protocols?: { name: string; port: number }[];
}

const seeds: AssetSeed[] = [
  { name: 'web-prod-01', address: '10.20.10.11', platform: 'linux', node: nWeb.id, tags: ['env:prod', 'nginx'], description: 'Front web server', accounts: [['deploy', false, 'ssh_key'], ['root', true]] },
  { name: 'web-prod-02', address: '10.20.10.12', platform: 'linux', node: nWeb.id, tags: ['env:prod', 'nginx'], description: 'Front web server', accounts: [['deploy', false, 'ssh_key'], ['root', true]] },
  { name: 'api-prod-01', address: '10.20.10.21', platform: 'linux', node: nWeb.id, tags: ['env:prod', 'api'], description: 'Orders API', accounts: [['app', false, 'certificate'], ['root', true]] },
  { name: 'batch-prod-01', address: '10.20.10.31', platform: 'unix', node: nProd.id, tags: ['env:prod'], description: 'Nightly batch jobs', accounts: [['batch', false]] },
  { name: 'pg-orders-01', address: '10.20.20.11', platform: 'postgresql', node: nDb.id, tags: ['env:prod', 'pii'], description: 'Orders database (primary)', accounts: [['app_ro', false], ['postgres', true]] },
  { name: 'pg-orders-02', address: '10.20.20.12', platform: 'postgresql', node: nDb.id, tags: ['env:prod', 'replica'], description: 'Orders database (replica)', accounts: [['app_ro', false]] },
  { name: 'mysql-crm-01', address: '10.20.20.21', platform: 'mysql', node: nDb.id, tags: ['env:prod'], description: 'CRM database', accounts: [['crm', false], ['root', true]] },
  { name: 'mssql-erp-01', address: '10.20.20.31', platform: 'sqlserver', node: nDb.id, tags: ['env:prod', 'erp'], description: 'ERP database', accounts: [['erp_reader', false], ['sa', true]] },
  { name: 'oracle-fin-01', address: '10.20.20.41', platform: 'oracle', node: nDb.id, tags: ['env:prod', 'finance'], description: 'Finance', accounts: [['FIN_RO', false]] },
  { name: 'mongo-events-01', address: '10.20.20.51', platform: 'mongodb', node: nDb.id, tags: ['env:prod'], description: 'Event store', accounts: [['reader', false]] },
  { name: 'redis-cache-01', address: '10.20.20.61', platform: 'redis', node: nDb.id, tags: ['env:prod'], description: 'Session cache', accounts: [['default', false, 'token']] },
  { name: 'ch-analytics-01', address: '10.20.20.71', platform: 'clickhouse', node: nDb.id, tags: ['analytics'], description: 'Analytics warehouse', accounts: [['analyst', false]] },
  { name: 'dc-01', address: '10.20.30.10', platform: 'windows', node: nWin.id, tags: ['ad'], description: 'Domain controller', accounts: [['DEMO\\adm.roux', true], ['DEMO\\helpdesk', false]] },
  { name: 'rds-01', address: '10.20.30.21', platform: 'windows', node: nWin.id, tags: ['rds'], description: 'Remote desktop host', accounts: [['DEMO\\helpdesk', false]] },
  { name: 'fw-edge-01', address: '10.20.0.1', platform: 'network', node: nNet.id, tags: ['firewall'], description: 'Edge firewall', accounts: [['admin', true]] },
  { name: 'sw-core-01', address: '10.20.0.2', platform: 'network', node: nNet.id, tags: ['switch'], description: 'Core switch', accounts: [['netops', false]] },
  { name: 'k8s-prod', address: '10.20.40.10', platform: 'kubernetes', node: nK8s.id, tags: ['env:prod'], description: 'Production cluster', accounts: [['ops-viewer', false, 'token'], ['cluster-admin', true, 'token']] },
  { name: 'mac-build-01', address: '10.20.50.11', platform: 'macos', node: nStaging.id, tags: ['ci'], description: 'iOS build machine', accounts: [['builder', false]] },
  { name: 'web-staging-01', address: '10.20.60.11', platform: 'linux', node: nStaging.id, tags: ['env:staging'], description: 'Staging', accounts: [['deploy', false, 'ssh_key'], ['root', true]] },
  { name: 'legacy-erp-01', address: '10.20.60.31', platform: 'unix', node: nStaging.id, tags: ['legacy'], description: 'AIX ERP (Telnet only)', accounts: [['erpadm', true]], protocols: [{ name: 'telnet', port: 23 }] },
];

export const assets = seeds.map((s) => {
  const p = platforms.find((x) => x.id === s.platform)!;
  return {
    id: id('0000dddd'),
    org_id: ORG,
    name: s.name,
    address: s.address,
    platform: s.platform,
    node_id: s.node,
    description: s.description,
    status: 'active',
    protocols: s.protocols ?? p.protocols.filter((x) => p.default_protocols.includes(x.name)),
    active_accounts: s.accounts.length,
    tags: s.tags,
    ...(p.category === 'host' || p.category === 'network' ? { ssh_host_key_fingerprint: 'SHA256:' + btoa(s.name + s.address).replace(/=/g, '').slice(0, 43) } : {}),
    created_at: created,
    updated_at: iso(now - 9 * DAY),
  };
});

export const accounts = seeds.flatMap((s, i) =>
  s.accounts.map(([username, privileged, type]) => ({
    id: id('0000eeee'),
    org_id: ORG,
    asset_id: assets[i]!.id,
    asset_name: assets[i]!.name,
    username,
    credential_type: type ?? 'password',
    privileged,
    description: '',
    // A certificate account keeps no secret: OpenBao signs a key per connection (ADR-0120).
    has_secret: type !== 'certificate',
    ...(type === 'certificate' ? {} : { secret_updated_at: iso(now - (3 + i) * DAY) }),
    secret_from_template: false,
    status: 'active',
    created_at: created,
    updated_at: created,
  })),
);

export const assetByName = (name: string) => assets.find((a) => a.name === name)!;
export const accountOf = (asset: string, username: string) => accounts.find((a) => a.asset_name === asset && a.username === username)!;

/** What the demo user can open: everything but the finance database. */
/** The end of the batch account's access, four days from now (ADR-0127). */
const endsAt = Math.ceil((now + 4 * DAY) / (3600 * 1000)) * 3600 * 1000;

export function myAccessItems() {
  return assets
    .filter((a) => a.name !== 'oracle-fin-01')
    .map((a) => ({
      id: a.id,
      name: a.name,
      address: a.address,
      platform: a.platform,
      tags: a.tags,
      node_id: a.node_id,
      access: a.protocols.map((p) => ({
        protocol: p.name,
        port: p.port,
        accounts: accounts
          .filter((x) => x.asset_id === a.id)
          .map((x) => ({ id: x.id, username: x.username, credential_type: x.credential_type, privileged: x.privileged, actions: x.privileged ? ['connect'] : ['connect', 'download', 'upload'],
            // A time-boxed access, shown as "Access until" in the workspace (ADR-0127).
            ...(a.name === 'batch-prod-01' ? { ends_at: iso(endsAt) } : {}) })),
      })),
    }));
}

export function myTargets() {
  return {
    assets: myAccessItems().map((a) => ({
      id: a.id,
      name: a.name,
      address: a.address,
      platform: a.platform,
      tags: a.tags,
      node_id: a.node_id,
      ssh_port: 22,
      protocols: a.access.map((p) => p.protocol),
      accounts: a.access[0]?.accounts ?? [],
    })),
    nodes: nodes.map((x) => ({ id: x.id, name: x.name, ...(x.parent_id ? { parent_id: x.parent_id } : {}) })),
    truncated: false,
    ssh_gateway: { host: 'bastion.demo.invalid', port: 2222 },
  };
}

// --- Sessions, commands, recordings ---------------------------------------

interface ConnSeed {
  user: number;
  asset: string;
  account: string;
  ago: number;
  minutes: number;
  status: 'active' | 'closed' | 'failed';
  script?: string[];
  reason?: string;
}

const connSeeds: ConnSeed[] = [
  { user: 1, asset: 'web-prod-01', account: 'deploy', ago: 12 * MIN, minutes: 0, status: 'active', script: ['cd releases', 'ls -l', 'systemctl status nginx'] },
  { user: 2, asset: 'pg-orders-01', account: 'app_ro', ago: 25 * MIN, minutes: 0, status: 'active' },
  { user: 3, asset: 'dc-01', account: 'DEMO\\adm.roux', ago: 47 * MIN, minutes: 0, status: 'active' },
  { user: 0, asset: 'api-prod-01', account: 'app', ago: 2 * HOUR, minutes: 18, status: 'closed', script: ['uptime', 'df -h', 'tail /var/log/nginx/access.log', 'sudo reboot', 'exit'] },
  { user: 5, asset: 'web-prod-02', account: 'root', ago: 5 * HOUR, minutes: 9, status: 'closed', script: ['systemctl status nginx', 'free -h', 'exit'] },
  { user: 4, asset: 'web-staging-01', account: 'deploy', ago: 20 * HOUR, minutes: 34, status: 'closed', script: ['ls', 'cat README.md', 'exit'] },
  { user: 1, asset: 'k8s-prod', account: 'ops-viewer', ago: 26 * HOUR, minutes: 6, status: 'closed' },
  { user: 6, asset: 'sw-core-01', account: 'netops', ago: 30 * HOUR, minutes: 4, status: 'closed', script: ['hostname', 'exit'] },
  { user: 2, asset: 'mysql-crm-01', account: 'crm', ago: 2 * DAY, minutes: 22, status: 'closed' },
  { user: 4, asset: 'fw-edge-01', account: 'admin', ago: 2 * DAY + 3 * HOUR, minutes: 0, status: 'failed', reason: 'no_policy' },
  { user: 0, asset: 'batch-prod-01', account: 'batch', ago: 3 * DAY, minutes: 12, status: 'closed', script: ['ps aux', 'exit'] },
  { user: 3, asset: 'rds-01', account: 'DEMO\\helpdesk', ago: 4 * DAY, minutes: 51, status: 'closed' },
];

export const connections = connSeeds.map((c) => {
  const a = assetByName(c.asset);
  const acc = accountOf(c.asset, c.account);
  const u = users[c.user]!;
  const start = now - c.ago;
  const proto = a.protocols[0]?.name ?? 'ssh';
  return {
    id: id('0000ffff'),
    org_id: ORG,
    user_id: u.id,
    username: u.username,
    asset_id: a.id,
    asset_name: a.name,
    account_id: acc.id,
    account_username: acc.username,
    protocol: proto,
    gateway: proto === 'rdp' ? 'desktop-gateway' : proto === 'ssh' || proto === 'telnet' ? 'ssh-gateway' : proto === 'kubernetes' ? 'k8s-gateway' : 'db-gateway',
    client_address: `10.20.0.${String(50 + c.user)}`,
    status: c.status,
    reason: c.reason ?? '',
    actions: ['connect'],
    authorized_at: iso(start - 2000),
    expires_at: iso(start + 8 * HOUR),
    ...(c.status !== 'failed' ? { started_at: iso(start) } : {}),
    ...(c.status === 'closed' ? { ended_at: iso(start + c.minutes * MIN) } : {}),
    last_seen_at: iso(c.status === 'active' ? now - 4000 : start + c.minutes * MIN),
    _script: c.script,
    _privileged: acc.privileged,
  };
});

export function publicConnection(c: (typeof connections)[number]) {
  return Object.fromEntries(Object.entries(c).filter(([k]) => !k.startsWith('_')));
}

export function shellTarget(assetName: string, account: string, privileged: boolean): ShellTarget {
  const a = assets.find((x) => x.name === assetName);
  return {
    host: assetName,
    address: a?.address ?? '10.20.0.10',
    user: account.replace(/^.*\\/, ''),
    privileged,
    os: a?.platform === 'unix' ? 'rhel' : a?.platform === 'network' ? 'network' : 'debian',
  };
}

export function castFor(c: (typeof connections)[number]): string {
  return scriptedCast(shellTarget(c.asset_name, c.account_username, c._privileged), c._script ?? ['exit'], new Date(c.started_at ?? c.authorized_at).getTime());
}

/** The text lines of a demo recording with their offsets (ms), as the control plane indexes them (ADR-0122). */
export function castLines(c: (typeof connections)[number]): { at: number; text: string }[] {
  const out: { at: number; text: string }[] = [];
  let line = '';
  for (const raw of castFor(c).split('\n').slice(1)) {
    if (!raw.trim()) continue;
    const [t, kind, data] = JSON.parse(raw) as [number, string, string];
    if (kind !== 'o') continue;
    for (const ch of data.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g, '')) {
      if (ch === '\n') {
        if (line.trim()) out.push({ at: Math.round(t * 1000), text: line.trimEnd() });
        line = '';
      } else if (ch === '\r') {
        line = '';
      } else if (ch >= ' ') {
        line += ch;
      }
    }
  }
  return out;
}

export const policyDenyRebootId = id('00001111');

export const commands: (ReturnType<typeof commandOf> & { broadcast?: string })[] = connections.flatMap((c) =>
  (c._script ?? []).map((cmd, i) => commandOf(c, cmd, i)),
);

function commandOf(c: (typeof connections)[number], cmd: string, i: number) {
  const u = users.find((x) => x.id === c.user_id)!;
  const a = assetByName(c.asset_name);
  const at = new Date(c.started_at ?? c.authorized_at).getTime() + (i + 1) * 9000;
  const denied = cmd === 'sudo reboot';
  return {
    id: id('00002222'),
    connection_id: c.id,
    channel: 1,
    source: 'terminal',
    command: cmd,
    redacted: false,
    truncated: false,
    ...(denied ? {} : { exit_status: 0 }),
    started_at: iso(at),
    ended_at: iso(at + 400),
    ...(denied ? { policy: { id: policyDenyRebootId, name: 'production-no-reboot', version: 2, action: 'deny' } } : {}),
    user_id: u.id,
    username: u.username,
    user_display_name: u.display_name,
    asset_id: a.id,
    asset_name: a.name,
    asset_address: a.address,
    account_id: c.account_id,
    account_username: c.account_username,
    protocol: c.protocol,
  };
}

// --- Audit -----------------------------------------------------------------

export function auditEvents() {
  type Ev = { at: number; schema: string; actor?: (typeof users)[number] | null; outcome?: 'success' | 'failure'; target?: Record<string, unknown>; data?: Record<string, unknown>; source?: string };
  const evs: Ev[] = [];
  for (const c of connections) {
    const u = users.find((x) => x.id === c.user_id)!;
    const t = { type: 'connection', id: c.id, display: `${c.account_username}@${c.asset_name}` };
    const at = new Date(c.started_at ?? c.authorized_at).getTime();
    evs.push({ at: at - 2000, schema: 'bastionos.audit.access.decision/v1', actor: u, outcome: c.status === 'failed' ? 'failure' : 'success', target: t, data: { decision: c.status === 'failed' ? 'deny' : 'allow', protocol: c.protocol } });
    if (c.status !== 'failed') evs.push({ at, schema: 'bastionos.audit.session.started/v1', actor: u, target: t, source: c.gateway });
    if (c.ended_at) evs.push({ at: new Date(c.ended_at).getTime(), schema: 'bastionos.audit.session.ended/v1', actor: u, target: t, source: c.gateway });
  }
  for (const cmd of commands) {
    const u = users.find((x) => x.id === cmd.user_id)!;
    evs.push({ at: new Date(cmd.started_at).getTime(), schema: 'bastionos.audit.session.command/v1', actor: u, outcome: cmd.policy ? 'failure' : 'success', target: { type: 'connection', id: cmd.connection_id, display: `${cmd.account_username}@${cmd.asset_name}` }, data: { command: cmd.command, ...(cmd.policy ? { policy: cmd.policy.name, action: 'deny' } : {}) }, source: 'ssh-gateway' });
  }
  for (let i = 0; i < 6; i++) evs.push({ at: now - (i * 7 + 1) * HOUR, schema: 'bastionos.audit.auth.login.succeeded/v1', actor: users[i % 5]!, data: { method: i % 2 ? 'password+totp' : 'oidc' } });
  evs.push({ at: now - 31 * HOUR, schema: 'bastionos.audit.auth.login.failed/v1', actor: null, outcome: 'failure', data: { username: 'admin', reason: 'invalid_credentials' } });
  evs.push({ at: now - 3 * HOUR, schema: 'bastionos.audit.admin.change/v1', actor: me, target: { type: 'access_policy', display: 'ops-linux-production' }, data: { resource: 'access_policy', action: 'update', fields: ['schedule'] } });
  evs.push({ at: now - 27 * HOUR, schema: 'bastionos.audit.admin.change/v1', actor: me, target: { type: 'asset', display: 'web-staging-01' }, data: { resource: 'asset', action: 'create', fields: ['name', 'address', 'platform'] } });
  evs.push({ at: now - 50 * HOUR, schema: 'bastionos.audit.admin.change/v1', actor: users[2]!, target: { type: 'account', display: 'postgres@pg-orders-01' }, data: { resource: 'account', action: 'update', fields: ['secret'] } });
  evs.push({ at: now - 4 * HOUR, schema: 'bastionos.audit.recording.replayed/v1', actor: me, target: { type: 'connection', display: 'app@api-prod-01' } });
  evs.sort((a, b) => b.at - a.at);
  let prev = '0'.repeat(64);
  return evs.map((e, i) => {
    const seq = evs.length - i;
    const hash = (seq * 2654435761).toString(16).padStart(8, '0').repeat(8).slice(0, 64);
    const out = {
      hash,
      envelope: {
        id: id('00003333'),
        schema: e.schema,
        time: iso(e.at),
        org_id: ORG,
        source: e.source ?? 'controlplane',
        actor: e.actor ? { type: 'user', id: e.actor.id, display: e.actor.username } : { type: 'anonymous' },
        ...(e.target ? { target: e.target } : {}),
        outcome: e.outcome ?? 'success',
        ...(e.data ? { data: e.data } : {}),
        chain: { seq, prev_hash: prev },
      },
    };
    prev = hash;
    return out;
  });
}

// --- Policies ----------------------------------------------------------------

const weekdays = ['mon', 'tue', 'wed', 'thu', 'fri'];
export const accessPolicies = [
  { name: 'ops-linux-production', description: 'Linux team on production web and API servers', subjects: { groups: [groups[0]!.id] }, targets: { nodes: [nWeb.id] }, protocols: ['ssh', 'sftp'], schedule: [] as unknown[] },
  { name: 'dba-databases', description: 'DBAs on every database', subjects: { groups: [groups[1]!.id] }, targets: { nodes: [nDb.id] }, protocols: [], schedule: [] },
  { name: 'windows-admins', description: 'RDP to Windows servers', subjects: { groups: [groups[2]!.id] }, targets: { nodes: [nWin.id] }, protocols: ['rdp'], schedule: [] },
  { name: 'contractors-office-hours', description: 'Contractors, staging only, office hours', subjects: { groups: [groups[4]!.id] }, targets: { nodes: [nStaging.id] }, protocols: ['ssh'], schedule: [{ days: weekdays, start: '08:00', end: '18:00' }] },
  { name: 'network-team', description: 'Network devices', subjects: { groups: [groups[3]!.id] }, targets: { nodes: [nNet.id] }, protocols: ['ssh'], schedule: [] },
].map((p) => ({
  id: id('00004444'),
  org_id: ORG,
  effect: 'allow',
  status: 'active',
  priority: 50,
  all_users: false,
  user_filter: [] as unknown[],
  all_assets: false,
  asset_filter: [] as unknown[],
  account_names: [] as string[],
  source_cidrs: [],
  source_ranges: [] as string[],
  time_zone: 'Europe/Zurich',
  actions: ['connect', 'download', 'upload'],
  created_at: created,
  updated_at: iso(now - 3 * HOUR),
  ...p,
}));

export const commandPolicies = [
  { id: policyDenyRebootId, name: 'production-no-reboot', description: 'No reboot or shutdown on production', priority: 10, action: 'deny', match: 'regex', patterns: ['^(sudo\\s+)?(shutdown|reboot|halt|poweroff)\\b'], targets: { nodes: [nProd.id] } },
  { id: id('00001111'), name: 'no-destructive-rm', description: 'Refuse rm -rf on the root', priority: 5, action: 'deny', match: 'regex', patterns: ['rm\\s+-[a-z]*rf?\\s+/(\\s|$)'], targets: {} },
  { id: id('00001111'), name: 'review-db-drop', description: 'DROP needs a reviewer', priority: 20, action: 'review', match: 'contains', patterns: ['DROP TABLE', 'DROP DATABASE'], targets: { nodes: [nDb.id] } },
  { id: id('00001111'), name: 'alert-sudo-su', description: 'Alert on sudo su', priority: 50, action: 'alert', match: 'contains', patterns: ['sudo su'], targets: {} },
].map((p, i) => ({
  org_id: ORG,
  status: 'active',
  ignore_case: true,
  protocols: [],
  subjects: {},
  everyone: true,
  version: i === 0 ? 2 : 1,
  created_at: created,
  updated_at: created,
  ...p,
}));

export const maskingPolicies = [
  { id: id('00001112'), name: 'card-numbers', description: 'Card numbers and IBANs for support', priority: 10, columns: ['card_number', '*iban*'], method: 'partial', keep_start: 0, keep_end: 4, targets: { nodes: [nDb.id] } },
  { id: id('00001112'), name: 'email-addresses', description: '', priority: 20, columns: ['email', '*_email'], method: 'email', keep_start: 0, keep_end: 0, targets: {} },
  { id: id('00001112'), name: 'phone-numbers', description: '', priority: 30, columns: ['phone*', 'mobile'], method: 'redact', keep_start: 0, keep_end: 0, targets: {} },
].map((p) => ({
  org_id: ORG,
  status: 'active',
  protocols: [],
  subjects: {},
  everyone: true,
  mask_text: '******',
  user_filter: [],
  asset_filter: [],
  account_names: [],
  version: 1,
  created_at: created,
  updated_at: created,
  ...p,
}));

export const clipboardPolicies = [
  { name: 'no-paste-production', description: 'Nothing pasted into production desktops', priority: 10, operations: ['paste'], action: 'deny', asset_filter: [{ attr: 'node', op: 'equals', values: ['Production'] }] },
  { name: 'short-copies', description: 'Short texts out of the Windows servers', priority: 20, operations: ['copy'], action: 'allow', copy_max_chars: 2000, download_max_bytes: 10 << 20, asset_filter: [{ attr: 'platform', op: 'equals', values: ['windows'] }] },
].map((p) => ({
  id: id('00001113'),
  org_id: ORG,
  status: 'active',
  subjects: {},
  everyone: true,
  user_filter: [],
  targets: {},
  account_names: [],
  copy_max_chars: 0,
  paste_max_chars: 0,
  download_max_bytes: 0,
  upload_max_bytes: 0,
  version: 1,
  created_at: created,
  updated_at: created,
  ...p,
}));

// --- Installation ------------------------------------------------------------

export const FEATURES = ['sso', 'custom-roles', 'oracle', 'sqlserver', 'remote-gateways', 'siem-export', 'radius', 'scim', 'branding', 'multi-org', 'supervision', 'long-retention', 'ha-active-passive', 'sms-alerts', 'ha-active-active'];
export const MODULES = ['access-workflow', 'secrets-autopilot', 'infrastructure-discovery', 'compliance-center', 'operations-ha', 'security-intelligence'];

export const license = {
  installation_id: '00000000-de00-4000-8000-0000000000ff',
  status: 'active',
  edition: 'ultimate',
  tier: 'ultimate',
  features: FEATURES,
  assets: { max: 0, used: assets.length },
  clock_behind: false,
  license: {
    license_id: 'DEMO-0000-0000',
    customer_id: 'demo',
    edition: 'ultimate',
    tier: 'ultimate',
    max_assets: 0,
    features: FEATURES,
    kid: 'demo',
    modules: MODULES,
    total_privileged_users: 25,
    not_before: iso(now - 30 * DAY),
    not_after: iso(now + 335 * DAY),
    grace_until: iso(now + 349 * DAY),
  },
  registry_version: 1,
  imported_at: iso(now - 30 * DAY),
  modules: MODULES,
  seats: { entitled: 25, used: 6 },
};

export const PERMISSIONS = [
  'organization:read', 'organization:update', 'members:read', 'members:write', 'groups:read', 'groups:write', 'roles:read', 'roles:write', 'audit:read',
  'assets:read', 'assets:write', 'assets:disable', 'assets:delete', 'history:erase', 'accounts:read', 'accounts:write', 'secrets:write', 'secrets:export', 'policies:read', 'policies:write', 'sessions:read', 'sessions:terminate',
  'sessions:monitor', 'recordings:read', 'directories:read', 'directories:write', 'identity_providers:read', 'identity_providers:write', 'panic:freeze', 'panic:lift',
  'access_requests:read', 'access_requests:configure', 'compliance:read', 'compliance:manage', 'security:read', 'security:manage',
  'installation:organizations:read', 'installation:organizations:write', 'installation:users:read', 'installation:users:write', 'installation:audit:read',
  'installation:license:read', 'installation:license:write', 'installation:branding:write', 'installation:panic:freeze', 'installation:panic:read',
  'installation:panic:configure', 'installation:audit-export:read', 'installation:audit-export:write', 'installation:alerts:read', 'installation:alerts:write', 'installation:ha:manage',
  'installation:operations:read', 'installation:operations:manage', 'installation:system:read', 'installation:system:write',
];

/** The ready-made scopes of API tokens, as the control plane lists them (ADR-0141). */
export const API_TOKEN_PRESETS = {
  presets: [
    { name: 'read_only', permissions: PERMISSIONS.filter((p) => p.endsWith(':read')) },
    { name: 'inventory_read', permissions: ['organization:read', 'assets:read', 'accounts:read'] },
    { name: 'inventory_manage', permissions: ['organization:read', 'assets:read', 'assets:write', 'assets:disable', 'accounts:read', 'accounts:write', 'secrets:write'] },
    { name: 'audit_read', permissions: ['organization:read', 'audit:read', 'sessions:read', 'recordings:read', 'installation:audit:read', 'installation:audit-export:read'] },
    { name: 'identities_manage', permissions: ['organization:read', 'members:read', 'members:write', 'groups:read', 'groups:write', 'installation:organizations:read', 'installation:users:read', 'installation:users:write'] },
    { name: 'access_manage', permissions: ['organization:read', 'members:read', 'groups:read', 'assets:read', 'accounts:read', 'policies:read', 'policies:write', 'access_requests:read'] },
    { name: 'monitoring', permissions: ['organization:read', 'sessions:read', 'installation:operations:read', 'installation:alerts:read'] },
  ],
  permissions: PERMISSIONS.filter((p) => p !== 'secrets:export' && p !== 'history:erase'),
};

export interface DemoApiToken {
  id: string; user_id: string; username: string; name: string; prefix: string; preset: string; permissions: string[];
  org_id?: string; created_at: string; expires_at: string; last_used_at?: string; last_used_address?: string;
  revoked_at?: string; status: string;
}

/** API tokens of the demo's users: a CMDB import, a weekly report, a SIEM. */
/** The visitor's SSH keys. */
export function sshKeys(): { id: string; name: string; public_key: string; fingerprint: string; created_at: string; last_used_at?: string; last_used_address?: string }[] {
  return [
    {
      id: '55f0a000-0000-4000-8000-000000000001', name: 'portable', public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoOnlyDemoOnlyDemoOnlyDemoOnlyDemoOnlyDe',
      fingerprint: 'SHA256:4kPq2Zr8nVx1Lb7TdYw0HsJf5GmCe9UaRo3EiKtNy6M', created_at: iso(now - 21 * DAY),
      last_used_at: iso(now - 3 * 3_600_000), last_used_address: '10.20.0.14',
    },
  ];
}

export function apiTokens(): DemoApiToken[] {
  const tok = (u: (typeof users)[number], name: string, prefix: string, preset: string, created: number, days: number, used?: number, address?: string) => ({
    id: `7a1e0c00-0000-4000-8000-${prefix.toLowerCase().padEnd(12, '0').slice(0, 12)}`,
    user_id: u.id, username: u.username, name, prefix, preset,
    permissions: API_TOKEN_PRESETS.presets.find((p) => p.name === preset)?.permissions ?? [],
    created_at: iso(now - created * DAY), expires_at: iso(now + days * DAY),
    ...(used !== undefined ? { last_used_at: iso(now - used * 60_000), last_used_address: address ?? '10.20.0.14' } : {}),
    status: 'active',
  });
  return [
    tok(me, 'import-cmdb', 'Q3fk9TzA', 'inventory_manage', 12, 78, 42, '10.20.0.31'),
    tok(me, 'rapport-hebdo', 'm2PxL0aB', 'read_only', 40, 325, 60 * 24 * 3),
    tok(users[2]!, 'siem-wazuh', 'Hc81vWq4', 'audit_read', 20, 70, 3, '10.20.0.40'),
  ];
}

export function activity(count: number) {
  const days = [];
  for (let i = count - 1; i >= 0; i--) {
    const d = new Date(now - i * DAY);
    const weekend = d.getDay() === 0 || d.getDay() === 6;
    const base = weekend ? 6 : 38;
    days.push({ day: d.toISOString().slice(0, 10), connections: base + ((i * 17) % 23), failed: (i * 5) % 4 });
  }
  return {
    days,
    top_assets: ['web-prod-01', 'pg-orders-01', 'api-prod-01', 'dc-01', 'k8s-prod'].map((name, i) => ({ asset_id: assetByName(name).id, asset_name: name, connections: 96 - i * 17 })),
    users: 7,
    open: connections.filter((c) => c.status === 'active').length,
  };
}

/** The organization's SSH certificate authority (ADR-0120), already set up. */
export const sshCA = {
  public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoCertificateAuthorityOfDemoCorpKeyOnlyNotReal bastionos-ca:demo',
  sha256: 'SHA256:q3Hd1Yw7m0cC9pXr4vA2eLk8sTn6bZ5uFjG0iOyRDeM',
  setup_script: [
    '#!/bin/sh',
    '# BastionOS: trust the SSH certificate authority of the organization Demo Corp.',
    'set -eu',
    "cat > /etc/ssh/bastionos_ca.pub <<'EOF'",
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoCertificateAuthorityOfDemoCorpKeyOnlyNotReal bastionos-ca:demo',
    'EOF',
    "echo 'TrustedUserCAKeys /etc/ssh/bastionos_ca.pub' > /etc/ssh/sshd_config.d/50-bastionos-ca.conf",
    'sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd)',
    '',
  ].join('\n'),
};

/** What a Proxmox VE cluster or a vCenter lists in the import dialog (ADR-0121). */
export function hypervisorMachines(kind: string) {
  const vm = (key: string, name: string, address: string, platform: string, type: 'vm' | 'container', power: string, host: string, description: string) => {
    const known = assets.find((a) => a.name === name);
    return { key, name, address, platform, type, power, host, description, ...(known ? { asset: { id: known.id, name: known.name } } : {}) };
  };
  if (kind === 'proxmox') {
    return [
      vm('pve1/qemu/101', 'web-prod-01', '10.20.10.11', 'linux', 'vm', 'running', 'pve1', 'Debian 12'),
      vm('pve1/qemu/102', 'git-01', '10.20.70.11', 'linux', 'vm', 'running', 'pve1', 'Debian 12, Forgejo'),
      vm('pve1/qemu/103', 'monitoring-01', '10.20.70.12', 'linux', 'vm', 'running', 'pve1', 'Ubuntu 24.04, Grafana'),
      vm('pve2/lxc/201', 'dns-01', '10.20.70.21', 'linux', 'container', 'running', 'pve2', 'Alpine, Unbound'),
      vm('pve2/lxc/202', 'proxy-01', '10.20.70.22', 'linux', 'container', 'running', 'pve2', 'Debian 12, HAProxy'),
      vm('pve2/qemu/204', 'win-jump-01', '10.20.70.31', 'windows', 'vm', 'running', 'pve2', 'Windows Server 2022'),
      vm('pve2/qemu/205', 'test-old-01', '', 'linux', 'vm', 'stopped', 'pve2', 'Stopped, no guest agent'),
    ];
  }
  return [
    vm('vm-1001', 'erp-app-01', '10.20.80.11', 'linux', 'vm', 'poweredOn', 'esx-01', 'Red Hat Enterprise Linux 9'),
    vm('vm-1002', 'erp-app-02', '10.20.80.12', 'linux', 'vm', 'poweredOn', 'esx-02', 'Red Hat Enterprise Linux 9'),
    vm('vm-1003', 'file-01', '10.20.80.21', 'windows', 'vm', 'poweredOn', 'esx-01', 'Windows Server 2022'),
    vm('vm-1004', 'rds-01', '10.20.30.21', 'windows', 'vm', 'poweredOn', 'esx-02', 'Windows Server 2019'),
    vm('vm-1005', 'backup-01', '10.20.80.31', 'linux', 'vm', 'poweredOn', 'esx-02', 'Ubuntu 22.04, Veeam repository'),
  ];
}
