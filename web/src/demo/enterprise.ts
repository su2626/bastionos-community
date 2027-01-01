// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Fictitious data of the Enterprise screens: access requests, secrets
// rotation, discovery, compliance, detections, operations, SMS alerts,
// directories and identity providers, zones, connectors and relays.

import * as D from './data';
import { DEMO_VERSION } from './version';
import { uuid } from './synth';

const H = 3_600_000;
const DAY = 24 * H;
const now = Date.now();
const at = (ms: number) => D.iso(now + ms);
const party = (u: (typeof D.users)[number]) => ({ id: u.id, name: u.display_name });
const [camille, lucas, emma, , lea, hugo, sarah] = D.users as [typeof D.me, typeof D.me, typeof D.me, typeof D.me, typeof D.me, typeof D.me, typeof D.me];
const base = { org_id: D.ORG, created_at: at(-60 * DAY), updated_at: at(-5 * DAY) };

const stages = [
  { name: 'Team lead', approvers: { users: [camille.id] }, required: 1 },
  { name: 'Security', approvers: { users: [sarah.id] }, required: 1 },
];
const securityChannel = uuid();

// The designer's flow (premium ADR-0012): a copy to security, then the
// weekend is refused, production goes through the team lead then
// security, the rest is granted at once.
export const workflow = {
  ...base,
  id: uuid(),
  name: 'privileged-production',
  description: 'Root and administrator accounts in production: team lead, then security',
  status: 'active',
  priority: 10,
  targets: { nodes: [D.nodes[0]!.id] },
  requesters: { all: true },
  actions: ['connect'],
  max_duration_minutes: 240,
  pending_hours: 24,
  version: 3,
  published_at: at(-5 * DAY),
  published_by: party(camille),
  flow: {
    start: 'notify-1',
    nodes: [
      { id: 'notify-1', kind: 'notify', name: 'Tell security', channels: [securityChannel], next: 'condition-1' },
      {
        id: 'condition-1',
        kind: 'condition',
        name: 'Risk',
        otherwise: 'grant-2',
        branches: [
          { name: 'Weekend', match: 'all', rules: [{ field: 'time', op: 'within', window: { days: [6, 7], from: '00:00', to: '23:59', timezone: 'Europe/Zurich' } }], next: 'deny-1' },
          { name: 'Production or long', match: 'any', rules: [{ field: 'targets', op: 'in', targets: { nodes: [D.nodes[0]!.id] } }, { field: 'duration', op: 'gt', minutes: 120 }], next: 'approval-1' },
        ],
      },
      { id: 'approval-1', kind: 'approval', name: 'Team lead', approvers: { users: [camille.id] }, required: 1, escalate_after_hours: 2, escalate_to: { users: [emma.id] }, next: 'approval-2' },
      { id: 'approval-2', kind: 'approval', name: 'Security', approvers: { users: [sarah.id] }, required: 1, next: 'grant-1' },
      { id: 'grant-1', kind: 'grant', name: 'Granted' },
      { id: 'grant-2', kind: 'grant', name: 'Granted at once' },
      { id: 'deny-1', kind: 'deny', name: 'Refused', message: 'No production access at the weekend: call the on-call lead.' },
    ],
  },
};

/** A dry run: production on a weekday, through both approvals. */
export const workflowTry = {
  applies: true,
  chosen: true,
  outcome: 'approval',
  version: 3,
  path: [
    { node: 'notify-1', kind: 'notify', name: 'Tell security' },
    { node: 'condition-1', kind: 'condition', name: 'Risk', branch: 'Production or long' },
    { node: 'approval-1', kind: 'approval', name: 'Team lead' },
    { node: 'approval-2', kind: 'approval', name: 'Security' },
    { node: 'grant-1', kind: 'grant', name: 'Granted' },
  ],
  stages,
};

export const workflowVersions = [3, 2, 1].map((v) => ({
  version: v,
  published_at: at(-(5 + (3 - v) * 9) * DAY),
  published_by: party(v === 1 ? sarah : camille),
  definition: { ...workflow, flow: v === 3 ? workflow.flow : { start: 'approval-1', nodes: workflow.flow.nodes.filter((n) => n.kind === 'approval' || n.id === 'grant-1') } },
}));

function request(u: typeof D.me, asset: string, account: string, status: string, reason: string, ago: number, stage: number, extra: Record<string, unknown> = {}) {
  const acc = D.accountOf(asset, account);
  return {
    id: uuid(),
    org_id: D.ORG,
    status,
    requester: party(u),
    account: { id: acc.id, username: acc.username, asset_id: acc.asset_id, asset_name: asset, protocols: ['ssh'] },
    actions: ['connect'],
    reason,
    duration_minutes: 60,
    max_duration_minutes: 480,
    workflow: { id: workflow.id, name: workflow.name },
    workflow_version: 3,
    path: [
      { node: 'notify-1', kind: 'notify', name: 'Tell security' },
      { node: 'condition-1', kind: 'condition', name: 'Risk', branch: 'Production or long' },
      { node: 'approval-1', kind: 'approval', name: 'Team lead' },
      { node: 'approval-2', kind: 'approval', name: 'Security' },
      { node: 'grant-1', kind: 'grant', name: 'Granted' },
    ],
    stages: stages.map((s, i) => ({
      name: s.name,
      required: 1,
      approvers: s.approvers,
      status: i < stage ? 'approved' : i === stage && status === 'pending' ? 'pending' : status === 'pending' ? 'waiting' : 'approved',
      decisions: i < stage || status !== 'pending' ? [{ user: party(i === 0 ? camille : sarah), decision: 'approve', at: at(-ago + (i + 1) * 600_000) }] : [],
    })),
    current_stage: stage,
    created_at: at(-ago),
    expires_at: at(-ago + 24 * H),
    can_approve: status === 'pending' && stage === 0,
    can_cancel: false,
    can_revoke: status === 'approved',
    ...extra,
  };
}

export const accessRequests = [
  request(hugo, 'web-prod-01', 'root', 'pending', 'INC-2291: nginx does not restart after the certificate renewal', 0.3 * H, 0),
  request(lucas, 'api-prod-01', 'root', 'pending', 'Kernel update, change CHG-0412', 2 * H, 1),
  request(camille, 'k8s-prod', 'cluster-admin', 'approved', 'Rotate the ingress certificates', 26 * H, 2, { decided_at: at(-25.5 * H), valid_from: at(-25.5 * H), valid_until: at(-24.5 * H), status: 'ended' }),
  request(lea, 'web-staging-01', 'root', 'approved', 'Install the monitoring agent', 5 * H, 2, { decided_at: at(-4.5 * H), valid_from: at(-4.5 * H), valid_until: at(-3.5 * H) }),
];

const schedule = (name: string, description: string, days: number, extra: Record<string, unknown>) => ({
  ...base,
  id: uuid(),
  name,
  description,
  status: 'active',
  interval_days: days,
  window: { start_hour: 2, hours: 3 },
  password_length: 32,
  credential_types: ['password'],
  systems: ['unix'],
  owner: party(emma),
  scanned_at: at(-6 * H),
  ...extra,
});
export const rotationSchedules = [
  schedule('databases-monthly', 'Database administrator accounts, every 30 days', 30, { targets: { nodes: [D.nodes[2]!.id] } }),
  schedule('linux-root-weekly', 'Root on production Linux servers, every week', 7, { targets: { nodes: [D.nodes[1]!.id] } }),
];
export const rotationRuns = [
  ['linux-root-weekly', 'web-prod-01', 'root', 'succeeded', 2],
  ['linux-root-weekly', 'web-prod-02', 'root', 'succeeded', 2],
  ['linux-root-weekly', 'api-prod-01', 'root', 'succeeded', 2],
  ['databases-monthly', 'pg-orders-01', 'postgres', 'succeeded', 9],
  ['databases-monthly', 'mysql-crm-01', 'root', 'failed', 9],
].map(([s, asset, user, status, ago]) => {
  const acc = D.accountOf(String(asset), String(user));
  const sch = rotationSchedules.find((x) => x.name === s)!;
  return { id: uuid(), org_id: D.ORG, schedule_id: sch.id, schedule_name: s, account_id: acc.id, asset_name: asset, username: user, owner_id: emma.id, status, ...(status === 'failed' ? { reason: 'target refused the new password: policy requires a special character' } : {}), created_at: at(-Number(ago) * DAY), ended_at: at(-Number(ago) * DAY + 40_000) };
});

const source = (name: string, kind: string, url: string, items: Record<string, number>) => ({
  ...base,
  id: uuid(),
  name,
  kind,
  url,
  ca_pem: '',
  username: kind === 'proxmox' ? 'bastionos@pve' : 'bastionos-read',
  status: 'active',
  name_prefix: '',
  tags: ['discovered'],
  auto_import: false,
  interval_minutes: 60,
  owner: party(camille),
  synced_at: at(-25 * 60_000),
  last_sync: { id: uuid(), status: 'succeeded', found: Object.values(items).reduce((a, b) => a + b, 0), ended_at: at(-25 * 60_000) },
  items: { new: 0, imported: 0, ignored: 0, changed: 0, missing: 0, ...items },
});
export const discoverySources = [
  source('Proxmox cluster', 'proxmox', 'https://pve.demo.invalid:8006', { new: 3, imported: 9, ignored: 1, changed: 1 }),
  source('NetBox', 'netbox', 'https://netbox.demo.invalid', { new: 2, imported: 11, missing: 1 }),
];
export const discoveryItems = [
  [0, 'vm-gitlab-01', '10.20.70.11', 'linux', 'running', 'new'],
  [0, 'vm-grafana-01', '10.20.70.12', 'linux', 'running', 'new'],
  [0, 'vm-win-print', '10.20.70.31', 'windows', 'stopped', 'new'],
  [1, 'pdu-rack-a', '10.20.0.40', 'network', '', 'new'],
  [1, 'ups-rack-a', '10.20.0.41', 'network', '', 'new'],
  [0, 'web-prod-01', '10.20.10.11', 'linux', 'running', 'imported'],
  [0, 'api-prod-01', '10.20.10.21', 'linux', 'running', 'imported'],
  [0, 'vm-old-test', '10.20.70.90', 'linux', 'stopped', 'ignored'],
].map(([s, n, a, p, pw, st]) => {
  const [name, address, platform, power, status] = [String(n), String(a), String(p), String(pw), String(st)];
  const src = discoverySources[Number(s)]!;
  const asset = D.assets.find((a) => a.name === name);
  return {
    id: uuid(),
    source_id: src.id,
    source_name: src.name,
    source_kind: src.kind,
    remote_id: `${src.kind === 'proxmox' ? 'qemu/' : 'dcim.device/'}${String(100 + name.length * 7)}`,
    name,
    address,
    platform,
    description: '',
    power,
    status,
    missing: false,
    changed: name === 'api-prod-01',
    ...(asset ? { asset: { id: asset.id, name: asset.name, status: 'active' }, imported_at: at(-30 * DAY) } : {}),
    first_seen_at: at(-40 * DAY),
    seen_at: at(-25 * 60_000),
  };
});

export const discoverySyncs = discoverySources.flatMap((src) =>
  [0, 1, 2].map((i) => ({
    id: uuid(),
    org_id: D.ORG,
    source_id: src.id,
    source_name: src.name,
    trigger: 'schedule',
    status: 'succeeded',
    found: src.last_sync.found,
    added: i === 2 ? 2 : 0,
    changed: i === 0 ? src.items.changed : 0,
    missing: 0,
    imported: 0,
    started_at: at(-25 * 60_000 - i * H),
    ended_at: at(-25 * 60_000 - i * H + 4000),
  })),
);

export const campaigns = [
  {
    id: uuid(),
    org_id: D.ORG,
    name: 'Q4 access review',
    description: 'Quarterly review of groups and access rules',
    kinds: ['group', 'policy'],
    group_ids: D.groups.map((g) => g.id),
    policy_ids: D.accessPolicies.map((p) => p.id),
    reviewer_ids: [camille.id, sarah.id],
    on_expiry: 'keep',
    repeat_days: 90,
    status: 'open',
    owner: party(sarah),
    created_at: at(-6 * DAY),
    due_at: at(8 * DAY),
    counts: { total: 23, pending: 9, kept: 12, revoked: 2, manual: 0, refused: 0, expired: 0 },
  },
];
export const evidencePacks = [{ id: uuid(), org_id: D.ORG, trigger: 'schedule', requested_by: party(sarah), status: 'ready', created_at: at(-3 * DAY), ready_at: at(-3 * DAY + 90_000), sha256: 'b7f0c0d6a3e1f2a9c4d58e7b1a0f6c3d2e9b8a7f6e5d4c3b2a1f0e9d8c7b6a59', size_bytes: 1_843_211 }];

const reportMonth = (back: number) => {
  const d = new Date(now);
  const m = new Date(d.getFullYear(), d.getMonth() - back, 1);
  return `${String(m.getFullYear())}-${String(m.getMonth() + 1).padStart(2, '0')}`;
};
export const complianceReports = [1, 2, 3].map((back, i) => ({
  id: uuid(),
  org_id: D.ORG,
  trigger: 'schedule',
  requested_by: party(sarah),
  month: reportMonth(back),
  language: 'en',
  status: 'ready',
  created_at: at(-(i * 30 + 11) * DAY),
  ready_at: at(-(i * 30 + 11) * DAY + 40_000),
  sha256: `${String(back)}c1ef3d2a1c0b9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4`,
  size_bytes: 69_004 + i * 1_311,
  delivery: 'sent',
  sent_at: at(-(i * 30 + 11) * DAY + 60_000),
  highlights: { unused_accesses: 7 + i * 3, off_hours_sessions: 3 + ((i * 2) % 3), members_without_mfa: 1 + Math.min(i, 1) },
}));
export const complianceReportSettings = {
  monthly: true,
  language: 'en',
  time_zone: 'Europe/Paris',
  work_days: [1, 2, 3, 4, 5],
  work_start: '07:00',
  work_end: '20:00',
  unused_days: 90,
  recipients: ['ciso@example.com', 'audit@example.com'],
  attach_pdf: true,
  owner: party(sarah),
  next_at: at(20 * DAY),
  updated_at: at(-40 * DAY),
  mail_configured: true,
};

const finding = (rule: string, severity: string, status: string, who: typeof D.me | null, detail: Record<string, unknown>, ago: number, extra: Record<string, unknown> = {}) => ({
  id: uuid(),
  rule,
  severity,
  status,
  ...(who ? { user_id: who.id, username: who.username } : {}),
  detail,
  occurrences: 1 + (rule.length % 4),
  first_seen: at(-ago - 2 * H),
  last_seen: at(-ago),
  updated_at: at(-ago),
  ...extra,
});
export const findings = [
  finding('sign_in_failures', 'high', 'open', lea, { failures: 7 }, 1.2 * H, { source_ip: '203.0.113.24' }),
  finding('unusual_hour', 'medium', 'open', hugo, { hour_utc: 3, sign_ins_before: 41 }, 20 * H),
  finding('first_privileged_access', 'medium', 'acknowledged', lucas, { protocol: 'ssh' }, 26 * H, { account: 'root', asset: 'web-prod-02', updated_by_name: camille.display_name, note: 'Planned maintenance' }),
  finding('secret_stale', 'low', 'open', null, { days: 212, secret_updated_at: at(-212 * DAY) }, 2 * DAY, { account: 'FIN_RO', asset: 'oracle-fin-01' }),
  finding('dormant_account', 'low', 'open', null, { last_used_at: at(-97 * DAY) }, 2 * DAY, { account: 'builder', asset: 'mac-build-01' }),
];
export function securitySummary() {
  const open: Record<string, number> = { high: 0, medium: 0, low: 0 };
  const rules: Record<string, number> = {};
  for (const f of findings) {
    if (f.status === 'open') open[f.severity] = (open[f.severity] ?? 0) + 1;
    rules[f.rule] = (rules[f.rule] ?? 0) + 1;
  }
  return { open, acknowledged: findings.filter((f) => f.status === 'acknowledged').length, rules, read_at: at(-H), scanned_at: at(-5 * 60_000) };
}

export function operationsOverview() {
  return {
    polled_at: at(-20_000),
    replicas: [
      { instance: 'cp-a', version: DEMO_VERSION, seen_at: at(-8000) },
      { instance: 'cp-b', version: DEMO_VERSION, seen_at: at(-6000) },
    ],
    open_incidents: 0,
    critical_incidents: 0,
    state: {
      generated_at: at(-20_000),
      control_plane: { instance: 'cp-a', version: DEMO_VERSION, status: 'ready', checks: { postgres: 'ok', openbao: 'ok', audit: 'ok' } },
      license: { status: 'active', edition: 'ultimate', not_after: D.license.license.not_after, seats_used: 6, seats_total: 25 },
      gateways: [
        { identity: 'ssh-gateway/gw-a', open: 2, seen_at: at(-4000) },
        { identity: 'ssh-gateway/gw-b', open: 1, seen_at: at(-5000) },
        { identity: 'db-gateway/gw-a', open: 1, seen_at: at(-4000) },
      ],
      audit_destinations: [{ id: uuid(), name: 'SIEM (syslog TLS)', kind: 'syslog', status: 'active', last_delivery_at: at(-30_000), backlog: 0 }],
      organizations: [{ id: D.ORG, slug: 'demo', name: 'Demo Corp', status: 'active', connectors: [{ id: zone.connector_id, name: 'site-geneva', status: 'connected', seen_at: at(-9000), instance: 'cn-1' }], relays: [{ id: relay.id, name: 'relay-dmz', status: 'connected', links: 2, seen_at: at(-7000) }], directories: [{ id: directory.id, name: 'Active Directory', status: 'active', last_run_at: at(-40 * 60_000), last_success_at: at(-40 * 60_000) }], checkpoint_at: at(-10 * 60_000), freezes: 0 }],
    },
  };
}
export const incidents = [
  { id: uuid(), kind: 'gateway_silent', severity: 'critical', status: 'closed', subject: 'ssh-gateway/gw-b', opened_at: at(-6 * DAY), closed_at: at(-6 * DAY + 94_000), duration_seconds: 94 },
  { id: uuid(), kind: 'directory_failing', severity: 'warning', status: 'closed', subject: 'Active Directory', org_id: D.ORG, org_slug: 'demo', opened_at: at(-11 * DAY), closed_at: at(-11 * DAY + 1_260_000), duration_seconds: 1260 },
];

export const smsAlerts = {
  status: 'active',
  label: 'BastionOS demo',
  language: 'en',
  provider: { kind: 'twilio', account: 'AC0000000000000000000000000000demo', sender: '+41000000000', has_secret: true },
  recipients: [
    { id: uuid(), name: 'On-call', phone: '+41 00 000 00 01', triggers: ['panic', 'command_denied', 'session_terminated', 'login_failures'], enabled: true },
    { id: uuid(), name: 'Security lead', phone: '+41 00 000 00 02', triggers: ['panic', 'audit_export_failing'], enabled: true },
  ],
  cooldown_seconds: 300,
  daily_limit: 50,
  login_failure_threshold: 5,
  sent_today: 1,
  last_sent_at: at(-1.2 * H),
  updated_at: at(-20 * DAY),
};

export const directory = {
  ...base,
  id: uuid(),
  name: 'Active Directory',
  flavor: 'active_directory',
  url: 'ldaps://dc-01.demo.invalid',
  fallback_urls: ['ldaps://dc-02.demo.invalid'],
  start_tls: false,
  ca_pem: '',
  bind_dn: 'CN=svc-bastionos,OU=Service,DC=demo,DC=invalid',
  has_bind_secret: true,
  user_base_dn: 'OU=Staff,DC=demo,DC=invalid',
  user_filter: '(&(objectClass=user)(memberOf=CN=bastion-users,OU=Groups,DC=demo,DC=invalid))',
  group_base_dn: 'OU=Groups,DC=demo,DC=invalid',
  group_filter: '(objectClass=group)',
  id_attribute: 'objectGUID',
  username_attribute: 'sAMAccountName',
  display_name_attribute: 'displayName',
  email_attribute: 'mail',
  group_name_attribute: 'cn',
  member_attribute: 'member',
  create_groups: false,
  sync_interval_minutes: 60,
  status: 'active',
  last_error: '',
  last_run_at: at(-40 * 60_000),
  last_success_at: at(-40 * 60_000),
  synchronized: true,
  active_users: 214,
};

export const identityProvider = {
  ...base,
  id: uuid(),
  name: 'Entra ID',
  protocol: 'oidc',
  issuer: 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0',
  client_id: '00000000-0000-0000-0000-00000000demo',
  has_client_secret: true,
  scopes: 'openid profile email offline_access',
  username_claim: 'preferred_username',
  display_name_claim: 'name',
  email_claim: 'email',
  groups_claim: 'groups',
  create_users: true,
  mfa: 'provider',
  show_on_login: true,
  through_relays: false,
  status: 'active',
  redirect_uri: 'https://bastion.demo.invalid/api/v1/auth/sso/callback',
};

export const zone = { ...base, id: uuid(), name: 'site-geneva', description: 'Geneva plant, reached through the site gateway', connector_id: uuid(), connector_name: 'site-geneva', assets: 0 };
export const connector = { ...base, id: zone.connector_id, name: 'site-geneva', description: 'Outbound site gateway at the Geneva plant', status: 'active', connected: true, host_key_fingerprint: 'SHA256:q3Zt0c9P2b8u5mX1dJ7kVwYf4nR6sLaE0hGiT2oCpU', seen_at: at(-9000), seen_address: '198.51.100.7', seen_instance: 'cn-1', zones: 1 };
export const relay = { ...base, id: uuid(), name: 'relay-dmz', description: 'External access portal in the DMZ for remote staff', status: 'active', address: 'relay.demo.invalid:7443', host_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoDemoDemoDemoDemoDemoDemoDemoDemoDemo', public_name: 'access.demo.invalid', connected: true, connections: 1, links: [{ instance: 'cp-a', seen_at: at(-7000), connections: 1 }, { instance: 'cp-b', seen_at: at(-6500), connections: 0 }] };


/** Where access requests are told (premium ADR-0010). */
export const notificationChannels = [
  {
    ...base, id: securityChannel, name: 'security-oncall', kind: 'teams', status: 'active', language: 'en',
    events: ['granted'], workflows: [], include_reason: true, config: { host: 'contoso.webhook.office.com' }, has_secret: true,
  },
  {
    ...base, id: uuid(), name: 'ops-approvals', kind: 'slack', status: 'active', language: 'en',
    events: ['pending', 'granted', 'denied'], workflows: [], include_reason: true, config: { host: 'hooks.slack.com' }, has_secret: true,
    last_sent_at: at(-42 * 60_000),
  },
  {
    ...base, id: uuid(), name: 'security-team', kind: 'email', status: 'active', language: 'en',
    events: ['pending', 'granted', 'denied', 'revoked', 'ended'], workflows: [], include_reason: true,
    config: { smtp_host: 'smtp.example.com', smtp_port: 587, smtp_security: 'starttls', smtp_username: '', from: 'bastion@example.com',
      recipients: ['security@example.com'], to_approvers: true, to_requester: true }, has_secret: false,
    last_sent_at: at(-42 * 60_000),
  },
];

// Account discovery (ADR-0140): one job over the Linux assets, what it found.
const linuxHosts = D.assets.filter((a) => a.platform === 'linux').slice(0, 4);
const accountRun = { id: uuid(), org_id: D.ORG, job_name: 'Linux servers', trigger: 'schedule', status: 'succeeded', hosts: linuxHosts.length, scanned: linuxHosts.length, failed: 0, found: linuxHosts.length * 24, added: 2, started_at: at(-3 * H), ended_at: at(-3 * H + 50_000) };
export const accountJobs = [
  { ...base, id: uuid(), name: 'Linux servers', all_assets: true, node_ids: [], asset_ids: [], status: 'active', interval_minutes: 1440, owner: party(camille), ran_at: accountRun.started_at, last_run: { ...accountRun, job_id: '' } },
];
accountJobs[0]!.last_run.job_id = accountJobs[0]!.id;
export const accountRuns = [{ ...accountRun, job_id: accountJobs[0]!.id }];
export const discoveredAccounts = linuxHosts.flatMap((h, i) =>
  [
    ['root', 0, ['root'], '/bin/bash', true],
    ['bastionos', 1001, ['sudo'], '/bin/bash', true],
    ['www-data', 33, ['www-data'], '/usr/sbin/nologin', false],
    ...(i === 0 ? [['deploy', 1002, ['deploy', 'sudo'], '/bin/bash', false]] : []),
    ...(i === 1 ? [['jenkins', 1003, ['jenkins'], '/bin/sh', false]] : []),
  ].map(([u, uid, groups, shell, managed]) => {
    const username = String(u);
    const g = groups as string[];
    return {
      id: uuid(), asset_id: h.id, asset_name: h.name, username, uid: Number(uid), gid: Number(uid), home: username === 'root' ? '/root' : `/home/${username}`,
      shell: String(shell), groups: g, login: !String(shell).endsWith('nologin'), privileged: uid === 0 || g.includes('sudo'), system: Number(uid) > 0 && Number(uid) < 1000,
      managed: Boolean(managed), ignored: false, missing: false, first_seen_at: at(-20 * DAY), seen_at: accountRun.started_at,
    };
  }),
);
export const accountHosts = linuxHosts.map((h) => {
  const mine = discoveredAccounts.filter((a) => a.asset_id === h.id);
  return {
    asset_id: h.id, asset_name: h.name, account_id: uuid(), username: 'bastionos', status: 'succeeded', scanned_at: accountRun.started_at,
    accounts: mine.length, unmanaged: mine.filter((a) => !a.managed).length, privileged: mine.filter((a) => a.privileged).length,
  };
});
