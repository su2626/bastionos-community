// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The demo's control plane, in the browser: window.fetch answers /api/v1
// from the fictitious data (data.ts), and from the OpenAPI contract for
// every other route. No request ever leaves the page.

import * as D from './data';
import { DEMO_VERSION } from './version';
import * as E from './enterprise';
import { findOperation, synth, uuid } from './synth';
import { LANGS, type Lang } from '../lib/i18n';
import { NO_NODE } from '../lib/inventory';

interface Req {
  method: string;
  path: string;
  params: URLSearchParams;
  body: Record<string, unknown>;
  m: RegExpExecArray;
}
type Handler = (r: Req) => unknown;

export const demoLang = (): Lang => {
  try {
    const asked = new URLSearchParams(location.search).get('lang');
    // The website's language, kept for the next visits and reloads.
    if (asked) localStorage.setItem('bastionos.demo.lang', asked);
    const l = asked ?? localStorage.getItem('bastionos.demo.lang') ?? navigator.language;
    const base = l.toLowerCase().slice(0, 2);
    return (LANGS as readonly string[]).includes(base) ? (base as Lang) : 'en';
  } catch {
    return 'en';
  }
};

const PREFS_KEY = 'bastionos.demo.prefs';

/** The visitor's theme choices, kept in this browser across reloads. */
function storedPrefs(): Record<string, unknown> {
  try {
    return JSON.parse(localStorage.getItem(PREFS_KEY) ?? '{}') as Record<string, unknown>;
  } catch {
    return {};
  }
}

function deletionRequest(a: { id: string; name: string }, by: { id: string; username: string }, reason: string, erase: boolean, at: number) {
  return {
    id: uuid(), asset_id: a.id, asset_name: a.name, requested_by: by.id, requested_by_username: by.username, reason,
    history: erase ? 'erase' : 'keep', status: 'pending', created_at: D.iso(at), self_approved: false,
  } as { id: string; asset_id: string; asset_name: string; requested_by: string; requested_by_username: string; reason: string; history: 'keep' | 'erase'; status: string; created_at: string; self_approved: boolean; comment?: string; decided_at?: string; decided_by?: string; decided_by_username?: string };
}

/** One deletion asked for by an operator, waiting for the administrator. */
function demoDeletions() {
  const a = D.assets.find((x) => x.name === 'batch-prod-01');
  return a ? [deletionRequest(a, D.users[1]!, demoLang() === 'fr' ? 'Remplacé par batch-prod-02' : 'Replaced by batch-prod-02', false, Date.now() - 3 * 3_600_000)] : [];
}

const state = {
  signedIn: true,
  prefs: { ui_theme: 'amber', terminal_theme: 'bastion', terminal_suggestions: true, ...storedPrefs(), locale: demoLang() } as Record<string, unknown>,
  assets: [...D.assets],
  accounts: [...D.accounts],
  connections: [...D.connections],
  terminated: new Set<string>(),
  apiTokens: D.apiTokens(),
  sshKeys: D.sshKeys(),
  reviews: demoReviews(),
  deletions: demoDeletions(),
  timeSync: { mode: 'servers', sources: ['10.20.0.10', '10.20.0.11'] } as Record<string, unknown>,
  smtp: {
    enabled: true, host: 'smtp.corp.example', port: 587, security: 'starttls', username: 'bastion', has_password: true,
    from_address: 'bastion@corp.example', from_name: 'BastionOS', language: 'fr',
  } as Record<string, unknown>,
  recordingStorage: {
    enabled: true, kind: 's3', can_delete: true, updated_at: D.iso(Date.now() - 86_400_000), updated_by: 'admin',
    s3: { endpoint: 'https://s3.corp.example', region: 'eu-central-1', bucket: 'bastion-recordings', prefix: 'prod', path_style: true, ca_pem: '', access_key: 'BASTIONRECORDINGS' },
    elsewhere: 128, elsewhere_bytes: 734_003_200, former_copies: 0, move: { state: 'idle', moved: 0, failed: 0 },
  } as Record<string, unknown>,
  notificationRules: new Map<string, Record<string, unknown>>(),
};

const textOf = (v: unknown) => (typeof v === 'string' ? v : '');

/** The pending deletion request of an asset (ADR-0165). */
const pendingDeletion = (asset: string) => state.deletions.find((q) => q.asset_id === asset && q.status === 'pending');

function withPending<A extends { id: string } | undefined>(a: A) {
  const q = a && pendingDeletion(a.id);
  return q ? { ...a, pending_deletion: { id: q.id, requested_by_username: q.requested_by_username, requested_at: q.created_at, history: q.history, mine: q.requested_by === D.me.id } } : a;
}

/** A request as the signed-in administrator sees it: they decide those of others. */
function deletionView(q: ReturnType<typeof deletionRequest>) {
  const status = state.assets.find((a) => a.id === q.asset_id)?.status;
  return { ...q, ...(status ? { asset_status: status } : {}), may_decide: q.status === 'pending' && q.requested_by !== D.me.id, may_erase_history: true };
}

function page<T>(items: T[], r: Req, match?: (x: T, q: string) => boolean) {
  const q = (r.params.get('q') ?? '').toLowerCase();
  const filtered = q && match ? items.filter((x) => match(x, q)) : items;
  return { items: filtered };
}

function session() {
  const t = Date.now();
  return {
    user: D.me,
    organizations: D.orgs,
    csrf_token: 'demo',
    expires_at: D.iso(t + 8 * 3_600_000),
    idle_expires_at: D.iso(t + 30 * 60_000),
    preferences: state.prefs,
    mfa_state: 'complete',
  };
}

function problem(status: number, code: string, title: string): Response {
  return new Response(JSON.stringify({ type: 'about:blank', status, code, title }), { status, headers: { 'Content-Type': 'application/problem+json' } });
}

const lang = demoLang();
const BANNERS: Record<Lang, string> = {
  fr: 'Démonstration : données fictives, tout se passe dans votre navigateur. Aucune connexion n’est réelle.',
  en: 'Demo: fictitious data, everything runs in your browser. No connection is real.',
  de: 'Demo: fiktive Daten, alles läuft in Ihrem Browser. Keine Verbindung ist echt.',
  it: 'Demo: dati fittizi, tutto avviene nel vostro browser. Nessuna connessione è reale.',
  es: 'Demostración: datos ficticios, todo ocurre en su navegador. Ninguna conexión es real.',
  pt: 'Demonstração: dados fictícios, tudo acontece no seu navegador. Nenhuma ligação é real.',
};
const banner = BANNERS[lang];

/** Who holds which role in the demo organization (one user or one group each). */
const BINDINGS: { role: string; user_id?: string; group_id?: string }[] = [
  { role: 'org_admin', user_id: D.me.id },
  { role: 'org_operator', group_id: D.groups[0]!.id },
  { role: 'org_auditor', user_id: D.users[6]!.id },
  { role: 'org_supervisor', user_id: D.users[2]!.id },
];

/** The permissions a custom role may hold, in the control plane's order (authz/custom.go). */
const ASSIGNABLE = [
  'organization:update', 'members:read', 'members:write', 'groups:read', 'groups:write', 'roles:read',
  'assets:read', 'assets:write', 'assets:disable', 'assets:delete', 'history:erase', 'accounts:read', 'accounts:write', 'secrets:write', 'secrets:export',
  'policies:read', 'policies:write', 'sessions:read', 'sessions:terminate', 'sessions:monitor', 'recordings:read', 'recordings:export',
  'audit:read', 'directories:read', 'identity_providers:read', 'panic:freeze', 'panic:lift',
  'access_requests:read', 'access_requests:configure', 'compliance:read', 'compliance:manage', 'security:read', 'security:manage',
];

/** What each built-in role grants in an organization (authz/authz.go). */
const BUILT_IN: Record<string, string[]> = {
  org_admin: ['organization:read', ...ASSIGNABLE, 'roles:write', 'directories:write', 'identity_providers:write'],
  org_auditor: ['organization:read', 'members:read', 'groups:read', 'roles:read', 'audit:read', 'assets:read', 'accounts:read', 'policies:read', 'sessions:read', 'recordings:read', 'directories:read', 'identity_providers:read', 'access_requests:read', 'compliance:read', 'security:read'],
  org_operator: ['organization:read', 'assets:read', 'assets:write', 'assets:disable', 'accounts:read', 'accounts:write', 'secrets:write'],
  org_access_manager: ['organization:read', 'members:read', 'groups:read', 'groups:write', 'assets:read', 'accounts:read', 'policies:read', 'policies:write', 'access_requests:read', 'access_requests:configure', 'compliance:read', 'compliance:manage'],
  org_supervisor: ['organization:read', 'members:read', 'assets:read', 'assets:delete', 'sessions:read', 'sessions:terminate', 'sessions:monitor', 'recordings:read', 'security:read'],
  org_responder: ['organization:read', 'members:read', 'assets:read', 'panic:freeze', 'security:read', 'security:manage'],
};

/** A user's organizations with their roles, direct and through their groups. */
function userOrganizations(user: string) {
  const groups = Object.entries(D.groupMembers).filter(([, ids]) => ids.includes(user)).map(([g]) => g);
  const roles = BINDINGS.filter((b) => b.user_id === user).map((b) => b.role);
  const groupRoles = BINDINGS.filter((b) => b.group_id && groups.includes(b.group_id)).map((b) => b.role);
  return [{ organization: D.orgs[1], roles, group_roles: groupRoles, custom_roles: [], group_custom_roles: [] }];
}

const ORG = '[^/]+';
const routes: [string, RegExp, Handler][] = [
  ['GET', /^\/system\/updates$/, () => ({ status: 'current', current: DEMO_VERSION, latest: DEMO_VERSION, checked_at: D.iso(Date.now() - 3_600_000) })],
  ['GET', /^\/system\/health$/, () => ({ service: 'controlplane', version: DEMO_VERSION, status: 'ready', checks: { postgres: 'ok', openbao: 'ok', audit: 'ok', ssh_gateway: 'ok' } })],
  ['GET', /^\/auth\/session$/, () => (state.signedIn ? session() : problem(401, 'UNAUTHENTICATED', 'Not signed in'))],
  ['POST', /^\/auth\/login$/, () => {
    state.signedIn = true;
    return session();
  }],
  ['POST', /^\/auth\/logout$/, () => {
    state.signedIn = false;
    return new Response(null, { status: 204 });
  }],
  ['GET', /^\/auth\/sso\/providers$/, () => ({ items: [] })],
  ['GET', /^\/me\/preferences$/, () => state.prefs],
  // API tokens (ADR-0141): the demo shows a token once, never a real one.
  ['GET', /^\/me\/ssh-keys$/, () => ({ items: state.sshKeys, ssh_gateway: { host: 'bastion.demo.invalid', port: 2222 } })],
  ['POST', /^\/me\/ssh-keys$/, (r) => {
    const [algorithm = '', blob = '', ...comment] = String(r.body.public_key).trim().split(/\s+/);
    if (!/^(ssh|ecdsa)-/.test(algorithm) || !blob) return problem(400, 'INVALID_SSH_KEY', 'Not a public key');
    const k = {
      id: uuid(), name: typeof r.body.name === 'string' ? r.body.name : comment.join(' ') || algorithm, public_key: `${algorithm} ${blob}`,
      fingerprint: `SHA256:${blob.replace(/[^A-Za-z0-9]/g, '').slice(-43)}`, created_at: D.iso(Date.now()),
    };
    state.sshKeys.unshift(k);
    return k;
  }],
  ['DELETE', /^\/me\/ssh-keys\/([^/]+)$/, (r) => {
    state.sshKeys = state.sshKeys.filter((k) => k.id !== r.m[1]);
    return undefined;
  }],
  ['GET', /^\/api-token-presets$/, () => D.API_TOKEN_PRESETS],
  ['GET', /^\/me\/api-tokens$/, () => ({ items: state.apiTokens.filter((t) => t.user_id === D.me.id) })],
  ['GET', /^\/api-tokens$/, () => ({ items: state.apiTokens })],
  ['POST', /^\/me\/api-tokens$/, (r) => {
    const prefix = 'Zk4pR7wN';
    const preset = String(r.body.preset);
    const t = {
      id: uuid(), user_id: D.me.id, username: D.me.username, name: String(r.body.name), prefix, preset,
      permissions: preset === 'custom' ? (r.body.permissions as string[]) : (D.API_TOKEN_PRESETS.presets.find((p) => p.name === preset)?.permissions ?? []),
      ...(typeof r.body.org_id === 'string' ? { org_id: r.body.org_id } : {}),
      created_at: D.iso(Date.now()), expires_at: String(r.body.expires_at), status: 'active',
    };
    state.apiTokens.unshift(t);
    return { token: t, secret: `bos_${prefix}DemoOnlyNotARealTokenDemoOnlyNotA` };
  }],
  ['DELETE', /^\/(?:me\/)?api-tokens\/([^/]+)$/, (r) => {
    const t = state.apiTokens.find((x) => x.id === r.m[1]);
    if (!t || t.status !== 'active') return problem(404, 'NOT_FOUND', 'Not found');
    t.status = 'revoked';
    t.revoked_at = D.iso(Date.now());
    return undefined;
  }],
  ['PATCH', /^\/me\/preferences$/, (r) => {
    Object.assign(state.prefs, r.body);
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(Object.fromEntries(Object.entries(state.prefs).filter(([k]) => k !== 'locale'))));
    } catch {
      // Without storage the choice lasts for this page only.
    }
    return state.prefs;
  }],
  ['GET', /^\/me\/mfa$/, () => ({ totp: true, confirmed_at: D.iso(Date.now() - 90 * 86_400_000), recovery_codes_left: 8, required: true, security_keys: 1, security_key_required: false, webauthn_available: true, radius: false })],
  ['GET', /^\/installation\/time-sync$/, () => demoTimeSync()],
  ['PUT', /^\/installation\/time-sync$/, (r) => {
    Object.assign(state.timeSync, r.body, { updated_at: D.iso(Date.now()), updated_by: 'admin' });
    return demoTimeSync();
  }],
  ['GET', /^\/installation\/smtp$/, () => state.smtp],
  ['PUT', /^\/installation\/smtp$/, (r) => {
    const { password, ...rest } = r.body;
    Object.assign(state.smtp, rest, { updated_at: D.iso(Date.now()), updated_by: 'admin' });
    if (typeof password === 'string') state.smtp.has_password = password !== '';
    return state.smtp;
  }],
  ['POST', /^\/installation\/smtp\/test$/, () => ({ sent: true })],
  ['GET', /^\/installation\/recording-storage$/, () => state.recordingStorage],
  ['PUT', /^\/installation\/recording-storage$/, (r) => {
    const s3 = { ...(r.body.s3 as Record<string, unknown> | undefined) };
    delete s3.secret_key;
    state.recordingStorage = { ...state.recordingStorage, kind: r.body.kind, s3: r.body.kind === 's3' ? s3 : undefined, updated_at: D.iso(Date.now()), updated_by: 'admin' };
    return state.recordingStorage;
  }],
  ['POST', /^\/installation\/recording-storage\/test$/, () => ({ ok: true, can_delete: true })],
  ['POST', /^\/installation\/recording-storage\/move$/, () => {
    const at = D.iso(Date.now());
    state.recordingStorage = {
      ...state.recordingStorage, elsewhere: 0, elsewhere_bytes: 0,
      move: { state: 'done', started_at: at, ended_at: at, moved: state.recordingStorage.elsewhere, failed: 0 },
    };
    return state.recordingStorage;
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/notification-rules$`), () => ({ smtp_enabled: state.smtp.enabled === true, items: demoRules() })],
  ['PUT', new RegExp(`^/orgs/${ORG}/notification-rules/[a-z_]+$`), (r) => {
    const event = r.path.split('/').pop() ?? '';
    state.notificationRules.set(event, { ...r.body, custom: true, updated_at: D.iso(Date.now()) });
    return demoRules().find((x) => x.event === event);
  }],
  ['DELETE', new RegExp(`^/orgs/${ORG}/notification-rules/[a-z_]+$`), (r) => {
    const event = r.path.split('/').pop() ?? '';
    state.notificationRules.delete(event);
    return demoRules().find((x) => x.event === event);
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/mail-outbox$`), () => ({ items: demoOutbox() })],
  ['GET', /^\/branding$/, () => ({ customized: true, banner: { text: banner, level: 'info' } })],
  ['GET', /^\/system\/license$/, () => D.license],
  ['GET', /^\/system\/tasks$/, () => demoTasks()],
  ['GET', /^\/panic$/, () => ({ frozen: false, key_holder: true, openbao: { configured: true, seal_allowed: true, reachable: true, sealed: false } })],
  ['GET', /^\/panic\/quorum$/, () => ({
    configured: true, armed: true, generation: 1, threshold: 2, configured_at: D.iso(Date.now() - 40 * 86_400_000),
    holders: [D.me, D.users[2]!, D.users[6]!].map((u) => ({ user_id: u.id, username: u.username, display_name: u.display_name, has_key: true, key_created_at: D.iso(Date.now() - 39 * 86_400_000) })),
  })],
  ['GET', /^\/panic\/freezes$/, () => ({ items: [] })],
  ['GET', /^\/platforms$/, () => ({ items: D.platforms })],
  ['GET', /^\/orgs$/, () => ({ items: D.orgs })],
  ['GET', /^\/orgs\/([^/]+)$/, (r) => D.orgs.find((o) => o.id === r.m[1]) ?? D.orgs[1]],
  ['GET', new RegExp(`^/orgs/${ORG}/permissions$`), () => ({ permissions: D.PERMISSIONS })],
  ['GET', new RegExp(`^/orgs/${ORG}/modules$`), () => ({ items: D.MODULES.map((id) => ({ id, entitled: true, configured: true })) })],
  ['GET', new RegExp(`^/orgs/${ORG}/inventory/summary$`), () => ({
    nodes: D.nodes.length,
    assets_active: state.assets.length,
    assets_disabled: 0,
    assets_without_account: 0,
    accounts_active: state.accounts.length,
    accounts_privileged: state.accounts.filter((a) => a.privileged).length,
    accounts_without_secret: 0,
  })],
  ['GET', new RegExp(`^/orgs/${ORG}/nodes$`), () => ({ items: D.nodes.map((n) => ({ ...n, assets: state.assets.filter((a) => a.node_id === n.id).length })) })],
  ['POST', new RegExp(`^/orgs/${ORG}/nodes$`), (r) => {
    const n = { ...D.nodes[0]!, id: uuid(), name: textOf(r.body.name), ...(r.body.parent_id ? { parent_id: textOf(r.body.parent_id) } : {}) };
    D.nodes.push(n);
    return n;
  }],
  ['PATCH', new RegExp(`^/orgs/${ORG}/nodes/([^/]+)$`), (r) => {
    const n = D.nodes.find((x) => x.id === r.m[1]);
    if (!n) return problem(404, 'NOT_FOUND', 'Not found');
    if (r.body.name) n.name = textOf(r.body.name);
    if (r.body.parent_id === NO_NODE) delete n.parent_id;
    else if (r.body.parent_id) n.parent_id = textOf(r.body.parent_id);
    return n;
  }],
  ['DELETE', new RegExp(`^/orgs/${ORG}/nodes/([^/]+)$`), (r) => {
    if (state.assets.some((a) => a.node_id === r.m[1]) || D.nodes.some((n) => n.parent_id === r.m[1])) return problem(409, 'NODE_NOT_EMPTY', 'The node is not empty');
    D.nodes.splice(D.nodes.findIndex((n) => n.id === r.m[1]), 1);
    return new Response(null, { status: 204 });
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/asset-tags$`), () => ({ items: [...new Set(state.assets.flatMap((a) => a.tags))].sort().map((tag) => ({ tag, assets: state.assets.filter((a) => a.tags.includes(tag)).length })) })],
  ['GET', new RegExp(`^/orgs/${ORG}/assets$`), (r) => {
    let items = state.assets;
    const platform = r.params.get('platform');
    const node = r.params.get('node_id');
    if (platform) items = items.filter((a) => a.platform === platform);
    if (node === NO_NODE) items = items.filter((a) => !a.node_id);
    else if (node) items = items.filter((a) => a.node_id === node || D.nodes.some((n) => n.id === a.node_id && n.parent_id === node));
    const tags = r.params.getAll('tag');
    if (tags.length) items = items.filter((a) => tags.every((t) => a.tags.includes(t)));
    return page(items.map((a) => withPending(a)), r, (a, q) => a.name.includes(q) || a.address.includes(q));
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/assets/([^/]+)$`), (r) => withPending(state.assets.find((a) => a.id === r.m[1])) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/assets/([^/]+)/deletion$`), (r) => {
    const past = state.connections.filter((c) => c.asset_id === r.m[1]);
    const open = past.filter((c) => c.status === 'active').length;
    return { sessions: past.length, open_sessions: open, recordings: past.length - open, recording_bytes: (past.length - open) * 412_000, commands: past.length * 9, file_transfers: past.length, rules_changed: 1, rules_deleted: 0, jump_zones: [], may_erase_history: true };
  }],
  ['PATCH', new RegExp(`^/orgs/${ORG}/assets/([^/]+)$`), (r) => {
    if (r.body.node_id === NO_NODE) r.body.node_id = undefined;
    state.assets = state.assets.map((a) => (a.id === r.m[1] ? { ...a, ...r.body, updated_at: D.iso(Date.now()) } : a));
    return withPending(state.assets.find((a) => a.id === r.m[1]));
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/assets/([^/]+)/deletion-requests$`), (r) => {
    const a = state.assets.find((x) => x.id === r.m[1]);
    if (!a) return problem(404, 'NOT_FOUND', 'Not found');
    if (pendingDeletion(a.id)) return problem(409, 'DELETION_ALREADY_REQUESTED', 'The deletion of this asset is already asked for');
    const q = deletionRequest(a, D.me, textOf(r.body.reason), r.body.history === 'erase', Date.now());
    state.deletions.unshift(q);
    return deletionView(q);
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/asset-deletion-requests$`), (r) => {
    const view = r.params.get('view') ?? 'to_review';
    const status = r.params.get('status');
    const items = state.deletions.map(deletionView)
      .filter((q) => (view === 'to_review' ? q.may_decide : view === 'mine' ? q.requested_by === D.me.id : true))
      .filter((q) => !status || q.status === status);
    return { items };
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/asset-deletion-requests/([^/]+)/(approve|deny|cancel)$`), (r) => {
    const q = state.deletions.find((x) => x.id === r.m[1]);
    if (!q) return problem(404, 'NOT_FOUND', 'Not found');
    if (q.status !== 'pending') return problem(409, 'REQUEST_DECIDED', 'This deletion request is already decided');
    if (r.m[2] === 'approve') {
      if (deletionView(q).asset_status !== 'disabled') return problem(409, 'ASSET_NOT_DISABLED', 'The asset must be disabled first');
      state.assets = state.assets.filter((a) => a.id !== q.asset_id);
      state.accounts = state.accounts.filter((a) => a.asset_id !== q.asset_id);
      if (q.history === 'erase') state.connections = state.connections.filter((c) => c.asset_id !== q.asset_id);
    }
    q.status = r.m[2] === 'approve' ? 'approved' : r.m[2] === 'deny' ? 'denied' : 'cancelled';
    q.comment = textOf(r.body.comment);
    q.decided_at = D.iso(Date.now());
    q.decided_by = D.me.id;
    q.decided_by_username = D.me.username;
    return deletionView(q);
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/assets/([^/]+)/accounts$`), (r) => ({ items: state.accounts.filter((a) => a.asset_id === r.m[1]) })],
  ['POST', new RegExp(`^/orgs/${ORG}/assets$`), (r) => {
    const p = D.platforms.find((x) => x.id === r.body.platform) ?? D.platforms[0]!;
    const a = { ...state.assets[0]!, id: uuid(), node_id: (r.body.node_id as string | undefined) ?? state.assets[0]!.node_id, tags: [], description: '', protocols: p.protocols.filter((x) => p.default_protocols.includes(x.name)), active_accounts: 0, created_at: D.iso(Date.now()), updated_at: D.iso(Date.now()), ...r.body } as (typeof state.assets)[number];
    state.assets.unshift(a);
    return a;
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/ssh-ca$`), () => D.sshCA],
  ['POST', new RegExp(`^/orgs/${ORG}/ssh-ca$`), () => D.sshCA],
  // Assets in CSV (ADR-0131): the demo says what each line would do and changes nothing.
  ['POST', new RegExp(`^/orgs/${ORG}/asset-csv$`), (r) => {
    const lines = (typeof r.body.csv === 'string' ? r.body.csv : '').split(/\r?\n/).slice(1);
    const rows = lines.flatMap((l, i) => {
      const name = l.split(/[;,]/)[0]?.trim() ?? '';
      if (name === '') return [];
      const known = state.assets.some((a) => a.name.toLowerCase() === name.toLowerCase());
      return [{ line: i + 2, name, action: known ? (r.body.update_existing ? 'unchanged' : 'skip') : 'create' }];
    });
    return { dry_run: true, rows, new_nodes: [] };
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/hypervisor-imports/preview$`), (r) => ({ machines: D.hypervisorMachines(r.body.kind === 'vmware' ? 'vmware' : 'proxmox') })],
  ['POST', new RegExp(`^/orgs/${ORG}/hypervisor-imports$`), (r) => {
    const machines = (r.body.machines ?? []) as { key: string; name: string; address: string; platform: string; description?: string }[];
    const results = machines.map((m) => {
      const known = state.assets.find((a) => a.name === m.name);
      if (known) return { key: m.key, outcome: 'updated', asset_id: known.id };
      const p = D.platforms.find((x) => x.id === m.platform) ?? D.platforms[0]!;
      const a = { ...state.assets[0]!, id: uuid(), name: m.name, address: m.address, platform: p.id, node_id: (r.body.node_id as string | undefined) ?? state.assets[0]!.node_id,
        tags: (r.body.tags as string[] | undefined) ?? [], description: m.description ?? '', protocols: p.protocols.filter((x) => p.default_protocols.includes(x.name)),
        active_accounts: 0, created_at: D.iso(Date.now()), updated_at: D.iso(Date.now()) };
      state.assets.unshift(a);
      return { key: m.key, outcome: 'created', asset_id: a.id };
    });
    return { results };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/accounts$`), (r) => page(state.accounts, r, (a, q) => a.username.toLowerCase().includes(q) || a.asset_name.includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/accounts/([^/]+)$`), (r) => state.accounts.find((a) => a.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/my-access$`), (r) => {
    const all = D.myAccessItems().filter((a) => state.assets.some((x) => x.id === a.id && x.status === 'active')).map((a) => withPending(a));
    const q = (r.params.get('q') ?? '').toLowerCase();
    const items = q ? all.filter((a) => a.name.includes(q) || a.address.includes(q)) : all;
    const platforms: Record<string, number> = {};
    for (const a of all) platforms[a.platform] = (platforms[a.platform] ?? 0) + 1;
    return { items, total: items.length, platforms, nodes: D.myTargets().nodes, truncated: false, ssh_gateway: { host: 'bastion.demo.invalid', port: 2222 } };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/members/([^/]+)/access$`), (r) => {
    // The demo's rules: the first allow grants everything; another member than the
    // signed-in one sees every other asset, so that the panels differ.
    const rule = D.accessPolicies.find((p) => p.effect === 'allow')?.id;
    const q = (r.params.get('q') ?? '').toLowerCase();
    const items = D.myAccessItems()
      .filter((_, i) => r.m[1] === D.me.id || i % 2 === 0)
      .filter((a) => !q || a.name.includes(q) || a.address.includes(q))
      .map((a) => ({ ...a, access: a.access.map((p) => ({ ...p, accounts: p.accounts.map((c) => ({ ...c, policy_ids: rule ? [rule] : [] })) })) }));
    return { items, total: items.length, platforms: {}, nodes: [], truncated: false, ssh_gateway: { host: 'bastion.demo.invalid', port: 2222 } };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/my-targets$`), () => D.myTargets()],
  ['POST', new RegExp(`^/orgs/${ORG}/terminal-tickets$`), (r) => {
    const acc = state.accounts.find((a) => a.id === r.body.account || a.username === r.body.account);
    const asset = state.assets.find((a) => a.id === r.body.asset || a.name === r.body.asset) ?? state.assets.find((a) => a.id === acc?.asset_id);
    if (!asset || !acc) return problem(403, 'ACCESS_DENIED', 'No policy grants this access');
    const p = D.platforms.find((x) => x.id === asset.platform);
    const protocol = p?.category === 'database' ? (asset.protocols[0]?.name === 'oracle' ? 'oracle' : asset.protocols[0]?.name === 'sqlserver' ? 'sqlserver' : asset.protocols[0]?.name === 'mysql' ? 'mysql' : 'postgresql') : undefined;
    return {
      ticket: ['demo', asset.name, acc.username, String(acc.privileged), (r.body.mode as string | undefined) ?? 'ssh'].map(encodeURIComponent).join('|'),
      mode: (r.body.mode as string | undefined) ?? 'ssh',
      account_id: acc.id,
      asset_name: asset.name,
      account_username: acc.username,
      expires_at: D.iso(Date.now() + 60_000),
      ...(protocol ? { protocol } : {}),
      ...(r.body.client === 'native' ? { rdp_gateway: { port: 3389 } } : {}),
    };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/connections$`), (r) => {
    const open = r.params.get('open') === 'true';
    const items = state.connections.filter((c) => !open || c.status === 'active').map(D.publicConnection);
    return { items };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/my-connections$`), () => ({ items: state.connections.filter((c) => c.user_id === D.me.id).map(D.publicConnection) })],
  ['GET', new RegExp(`^/orgs/${ORG}/connections/([^/]+)$`), (r) => {
    const c = state.connections.find((x) => x.id === r.m[1]);
    return c ? D.publicConnection(c) : problem(404, 'NOT_FOUND', 'Not found');
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/connections/([^/]+)/terminate$`), (r) => {
    const i = state.connections.findIndex((x) => x.id === r.m[1]);
    const c = state.connections[i];
    if (c) state.connections[i] = { ...c, status: 'closed', ended_at: D.iso(Date.now()), termination: { requested_at: D.iso(Date.now()), requested_by: D.me.id, reason: typeof r.body.reason === 'string' ? r.body.reason : '' } } as typeof c;
    return state.connections[i] ? D.publicConnection(state.connections[i]) : problem(404, 'NOT_FOUND', 'Not found');
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/connection-activity$`), (r) => D.activity(Number(r.params.get('days')) || 7)],
  ['GET', new RegExp(`^/orgs/${ORG}/connections/([^/]+)/commands$`), (r) => ({ items: D.commands.filter((c) => c.connection_id === r.m[1]) })],
  ['GET', new RegExp(`^/orgs/${ORG}/commands$`), (r) => {
    const q = (r.params.get('q') ?? r.params.get('command') ?? '').toLowerCase();
    const cast = r.params.get('broadcast') ?? '';
    const items = D.commands.filter((c) => (!q || c.command.toLowerCase().includes(q)) && (!cast || c.broadcast === cast));
    return { items, total: items.length, total_exact: true };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/recording-search$`), (r) => {
    const q = (r.params.get('q') ?? '').toLowerCase();
    const items = state.connections.flatMap((c) => {
      const started = new Date(c.started_at ?? c.authorized_at).getTime();
      const recorded = c._script && c.status === 'closed';
      const hits = [
        ...(recorded ? D.castLines(c) : [])
          .filter((l) => l.text.toLowerCase().includes(q))
          .map((l) => ({ kind: 'output', channel: 1, at: D.iso(started + l.at), offset_ms: l.at, text: l.text })),
        ...D.commands
          .filter((x) => x.connection_id === c.id && x.command.toLowerCase().includes(q))
          .map((x) => {
            const offset = new Date(x.started_at).getTime() - started;
            return { kind: 'command', channel: 1, at: x.started_at, ...(recorded ? { offset_ms: offset } : {}), text: x.command };
          }),
      ].sort((a, b) => a.at.localeCompare(b.at));
      if (hits.length === 0) return [];
      const p = D.publicConnection(c) as Record<string, unknown>;
      return [{ connection_id: c.id, user_id: c.user_id, username: c.username, asset_name: c.asset_name, account_username: c.account_username,
        protocol: c.protocol, authorized_at: c.authorized_at, started_at: p.started_at, ended_at: p.ended_at, hits: hits.length, items: hits.slice(0, 20) }];
    });
    return { items, total: items.length, total_exact: true, pending: 0 };
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/connections/([^/]+)/monitor-tickets$`), (r) => ({ ticket: `live|${r.m[1] ?? ''}`, monitor_id: uuid(), expires_at: D.iso(Date.now() + 60_000) })],
  ['GET', new RegExp(`^/orgs/${ORG}/connections/([^/]+)/recordings$`), (r) => {
    const c = state.connections.find((x) => x.id === r.m[1]);
    if (!c?._script || c.status !== 'closed') return { items: [] };
    return { items: [{ id: `${c.id.slice(0, -4)}0rec`, connection_id: c.id, channel: 1, status: 'stored', size_bytes: D.castFor(c).length, started_at: c.started_at, ended_at: c.ended_at }] };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/connections/([^/]+)/recordings/\\d+$`), (r) => {
    const c = state.connections.find((x) => x.id === r.m[1]);
    if (!c?._script) return problem(404, 'NOT_FOUND', 'Not found');
    return new Response(D.castFor(c), { status: 200, headers: { 'Content-Type': 'application/x-asciicast' } });
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/audit-events$`), (r) => {
    let items = D.auditEvents();
    const schema = r.params.get('schema');
    if (schema) items = items.filter((e) => e.envelope.schema.startsWith(schema.replace(/\*$/, '')));
    // The server's categories (audit.categories), by schema prefix.
    const cats: Record<string, string[]> = {
      auth: ['auth.'], admin: ['admin.'], access: ['access.', 'access_workflow.'], session: ['session.started', 'session.ended', 'session.terminated'],
      command: ['session.command'], transfer: ['transfer.'], recording: ['recording.'],
    };
    const cat = cats[r.params.get('category') ?? ''];
    if (cat) items = items.filter((e) => cat.some((p) => e.envelope.schema.startsWith(`bastionos.audit.${p}`)));
    const outcome = r.params.get('outcome');
    if (outcome) items = items.filter((e) => e.envelope.outcome === outcome);
    const actor = r.params.get('actor');
    if (actor) items = items.filter((e) => (e.envelope.actor as { id?: string }).id === actor);
    const limit = Number(r.params.get('limit') ?? '0');
    return { items: limit > 0 ? items.slice(0, limit) : items };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/audit-summary$`), (r) => {
    const days = Number(r.params.get('days') ?? '7');
    const zero = () => ({ sessions: 0, commands: 0, commands_refused: 0, transfers: 0, access_denied: 0, logins: 0, logins_failed: 0, admin_changes: 0, events: 0 });
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    start.setDate(start.getDate() - (days - 1));
    const out = Array.from({ length: days }, (_, i) => {
      const d = new Date(start);
      d.setDate(d.getDate() + i);
      return { day: `${String(d.getFullYear())}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`, ...zero() };
    });
    const totals = zero();
    const top = new Map<string, { id: string; display: string; sessions: number; commands_refused: number }>();
    for (const e of D.auditEvents()) {
      const at = new Date(e.envelope.time);
      const i = Math.floor((at.getTime() - start.getTime()) / 86_400_000);
      const day = out[i];
      if (!day) continue;
      const k = e.envelope.schema.replace(/^bastionos\.audit\./, '').replace(/\/v\d+$/, '');
      const failed = e.envelope.outcome === 'failure';
      const bump = (key: keyof ReturnType<typeof zero>) => { day[key]++; totals[key]++; };
      bump('events');
      const a = e.envelope.actor as { id?: string; display?: string };
      const who = a.id ? { id: a.id, display: a.display ?? a.id } : undefined;
      const row = who ? (top.get(who.id) ?? { id: who.id, display: who.display, sessions: 0, commands_refused: 0 }) : undefined;
      if (k === 'session.started') { bump('sessions'); if (row) row.sessions++; }
      if (k === 'session.command') { bump('commands'); if (failed) { bump('commands_refused'); if (row) row.commands_refused++; } }
      if (k.startsWith('transfer.')) bump('transfers');
      if (k === 'access.decision' && failed) bump('access_denied');
      if (k === 'auth.login.succeeded') bump('logins');
      if (k === 'auth.login.failed') bump('logins_failed');
      if (k === 'admin.change') bump('admin_changes');
      if (row && who) top.set(who.id, row);
    }
    const top_users = [...top.values()].filter((u) => u.sessions > 0).sort((a, b) => b.sessions - a.sessions).slice(0, 6);
    return { days: out, totals, top_users };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/audit-integrity$`), () => {
    const n = D.auditEvents().length;
    return { status: 'ok', events: n, first_seq: 1, checkpoints: 12, last_checkpoint: { seq: n, signed_at: D.iso(Date.now() - 600_000), key_version: 1 }, unsigned: 0 };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/members$`), (r) => page(D.users, r, (u, q) => u.username.includes(q) || u.display_name.toLowerCase().includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/members/([^/]+)$`), (r) => D.users.find((u) => u.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', /^\/users$/, (r) => page(D.users, r, (u, q) => u.username.includes(q) || u.display_name.toLowerCase().includes(q))],
  ['GET', /^\/users\/([^/]+)$/, (r) => D.users.find((u) => u.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', /^\/users\/([^/]+)\/organizations$/, (r) => ({ items: userOrganizations(r.m[1] ?? '') })],
  ['GET', new RegExp(`^/orgs/${ORG}/supervision-links$`), (r) => page(D.supervisionLinks, r, (l, q) => `${l.supervisor.name ?? ''} ${l.target.name ?? ''}`.includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/supervision-scope$`), (r) => {
    // Whoever oversees the organization, a group or a person, one level down.
    const links = D.supervisionLinks.filter((l) => l.supervisor.id === r.params.get('user_id')).map((l) => l.target);
    const all = links.some((t) => t.kind === 'organization');
    const seen = new Set(links.flatMap((t) => (t.kind === 'group' ? (D.groupMembers[t.id ?? ''] ?? []) : [t.id])));
    const items = D.users.filter((u) => (all || seen.has(u.id)) && u.username.includes(r.params.get('q') ?? ''));
    return { all, total: items.length, items };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/groups$`), (r) => page(D.groups, r, (g, q) => g.name.includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/groups/([^/]+)$`), (r) => D.groups.find((g) => g.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/groups/([^/]+)/members$`), (r) => ({ items: (D.groupMembers[r.m[1] ?? ''] ?? []).map((user_id) => ({ user_id, source: 'manual', created_at: D.iso(Date.now() - 60 * 86_400_000) })) })],
  ['GET', new RegExp(`^/orgs/${ORG}/role-bindings$`), () => ({ items: BINDINGS.map((b) => ({ id: uuid(), org_id: D.ORG, ...b })) })],
  ['GET', new RegExp(`^/orgs/${ORG}/roles$`), () => ({
    items: [],
    assignable_permissions: ASSIGNABLE,
    built_in: Object.entries(BUILT_IN).map(([role, permissions]) => ({ role, permissions, bindings: BINDINGS.filter((b) => b.role === role).length })),
  })],
  ['GET', new RegExp(`^/orgs/${ORG}/access-policies$`), (r) => page(D.accessPolicies, r, (p, q) => p.name.includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/access-policies/([^/]+)$`), (r) => D.accessPolicies.find((p) => p.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/command-policies$`), () => ({ items: D.commandPolicies })],
  ['GET', new RegExp(`^/orgs/${ORG}/command-policies/([^/]+)$`), (r) => D.commandPolicies.find((p) => p.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/masking-policies$`), () => ({ items: D.maskingPolicies })],
  ['GET', new RegExp(`^/orgs/${ORG}/clipboard-policies$`), () => ({ items: D.clipboardPolicies })],
  ['GET', /^\/installation\/settings$/, () => ({ gateway_loss_limit_seconds: 300, openbao_seal_allowed: true, openbao_configured: true, openbao_seal_permitted: true })],
  ['GET', new RegExp(`^/orgs/${ORG}/(command|connection)-reviews$`), (r) => {
    const view = r.params.get('view');
    const items = state.reviews.filter((x) => x.kind === r.m[1] && (view !== 'to_review' || x.status === 'pending')).map(withoutKind);
    return { items };
  }],
  ['POST', new RegExp(`^/orgs/${ORG}/(command|connection)-reviews/([^/]+)/(approve|deny)$`), (r) => {
    const x = state.reviews.find((y) => y.id === r.m[2]);
    if (!x) return problem(404, 'NOT_FOUND', 'Not found');
    Object.assign(x, { status: r.m[3] === 'approve' ? 'approved' : 'denied', decided_at: D.iso(Date.now()), decided_by: D.me.id, decided_by_username: D.me.username, comment: typeof r.body.comment === 'string' ? r.body.comment : '', may_decide: false });
    return withoutKind(x);
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/access-requests$`), (r) => {
    const status = r.params.get('status');
    const view = r.params.get('view');
    let items = E.accessRequests;
    if (status) items = items.filter((x) => x.status === status);
    if (view === 'mine') items = items.filter((x) => x.requester.id === D.me.id);
    if (view === 'to_approve' || view === 'approver') items = items.filter((x) => x.can_approve);
    return { items };
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/access-requests/([^/]+)$`), (r) => E.accessRequests.find((x) => x.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/access-request-targets$`), (r) => page(state.accounts.filter((a) => a.privileged).map((a) => ({ id: a.id, username: a.username, asset_id: a.asset_id, asset_name: a.asset_name, protocols: ['ssh'] })), r, (a, q) => a.asset_name.includes(q) || a.username.toLowerCase().includes(q))],
  ['GET', new RegExp(`^/orgs/${ORG}/approval-workflows$`), () => ({ items: [E.workflow] })],
  ['GET', new RegExp(`^/orgs/${ORG}/approval-workflows/[^/]+/versions$`), () => ({ items: E.workflowVersions })],
  ['POST', new RegExp(`^/orgs/${ORG}/approval-workflows/[^/]+/simulate$`), () => E.workflowTry],
  ['GET', new RegExp(`^/orgs/${ORG}/access-notification-channels$`), () => ({ items: E.notificationChannels })],
  ['GET', new RegExp(`^/orgs/${ORG}/rotation-schedules$`), () => ({ items: E.rotationSchedules })],
  ['GET', new RegExp(`^/orgs/${ORG}/rotation-runs$`), () => ({ items: E.rotationRuns })],
  ['GET', new RegExp(`^/orgs/${ORG}/discovery-sources$`), () => ({ items: E.discoverySources })],
  ['GET', new RegExp(`^/orgs/${ORG}/discovery-items$`), (r) => {
    const src = r.params.get('source_id');
    const st = r.params.get('state');
    let items = E.discoveryItems;
    if (src) items = items.filter((x) => x.source_id === src);
    if (st) items = items.filter((x) => x.status === st || (st === 'changed' && x.changed) || (st === 'missing' && x.missing));
    return page(items, r, (x, q) => x.name.includes(q) || x.address.includes(q));
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/discovery-syncs$`), () => ({ items: E.discoverySyncs })],
  ['GET', new RegExp(`^/orgs/${ORG}/account-discovery-jobs$`), () => ({ items: E.accountJobs })],
  ['GET', new RegExp(`^/orgs/${ORG}/account-discovery-runs$`), () => ({ items: E.accountRuns })],
  ['GET', new RegExp(`^/orgs/${ORG}/account-discovery-hosts$`), () => ({ items: E.accountHosts })],
  ['GET', new RegExp(`^/orgs/${ORG}/discovered-accounts$`), (r) => {
    const asset = r.params.get('asset_id');
    const st = r.params.get('state');
    let items = E.discoveredAccounts;
    if (asset) items = items.filter((x) => x.asset_id === asset);
    if (st === 'unmanaged') items = items.filter((x) => !x.managed && !x.ignored && !x.missing);
    else if (st === 'managed') items = items.filter((x) => x.managed);
    else if (st === 'ignored' || st === 'missing') items = [];
    if (r.params.get('privileged') === 'true') items = items.filter((x) => x.privileged);
    return page(items, r, (x, q) => x.asset_name.includes(q) || x.username.includes(q));
  }],
  ['GET', new RegExp(`^/orgs/${ORG}/recertification-campaigns$`), () => ({ items: E.campaigns })],
  ['GET', new RegExp(`^/orgs/${ORG}/recertification-campaigns/([^/]+)$`), (r) => E.campaigns.find((x) => x.id === r.m[1]) ?? problem(404, 'NOT_FOUND', 'Not found')],
  ['GET', new RegExp(`^/orgs/${ORG}/evidence-packs$`), () => ({ items: E.evidencePacks })],
  ['GET', new RegExp(`^/orgs/${ORG}/compliance-reports$`), () => ({ items: E.complianceReports })],
  ['GET', new RegExp(`^/orgs/${ORG}/compliance-report-settings$`), () => E.complianceReportSettings],
  ['GET', new RegExp(`^/orgs/${ORG}/security/summary$`), () => E.securitySummary()],
  ['GET', new RegExp(`^/orgs/${ORG}/security/findings$`), (r) => {
    const st = r.params.get('status');
    const sev = r.params.get('severity');
    return { items: E.findings.filter((f) => (!st || f.status === st) && (!sev || f.severity === sev)) };
  }],
  ['GET', /^\/system\/operations\/overview$/, () => E.operationsOverview()],
  ['GET', /^\/system\/operations\/incidents$/, (r) => ({ items: E.incidents.filter((i) => !r.params.get('status') || i.status === r.params.get('status')) })],
  ['GET', /^\/sms-alerts$/, () => E.smsAlerts],
  ['GET', new RegExp(`^/orgs/${ORG}/directories$`), () => ({ items: [E.directory] })],
  ['GET', new RegExp(`^/orgs/${ORG}/directories/([^/]+)$`), () => E.directory],
  ['GET', new RegExp(`^/orgs/${ORG}/identity-providers$`), () => ({ items: [E.identityProvider] })],
  ['GET', new RegExp(`^/orgs/${ORG}/identity-providers/([^/]+)$`), () => E.identityProvider],
  ['GET', new RegExp(`^/orgs/${ORG}/zones$`), () => ({ items: [E.zone] })],
  ['GET', new RegExp(`^/orgs/${ORG}/zones/([^/]+)$`), () => E.zone],
  ['GET', new RegExp(`^/orgs/${ORG}/connectors$`), () => ({ items: [E.connector] })],
  ['GET', new RegExp(`^/orgs/${ORG}/connectors/([^/]+)$`), () => E.connector],
  ['GET', new RegExp(`^/orgs/${ORG}/relays$`), () => ({ items: [E.relay] })],
  ['GET', new RegExp(`^/orgs/${ORG}/relays/([^/]+)$`), () => E.relay],
];

/** Schema-based answer for a route without fixture; null when unknown. */
/** A review as the API returns it, without the demo's own marker. */
function withoutKind<T extends { kind: string }>(x: T): Omit<T, 'kind'> {
  const out: Partial<T> = { ...x };
  delete out.kind;
  return out as Omit<T, 'kind'>;
}

/** Commands held at a terminal and accesses to confirm, waiting on the demo user. */
function demoReviews() {
  const now = Date.now();
  const u = (i: number) => D.users[i]!;
  const common = (i: number) => ({ user_id: u(i).id, username: u(i).username, review_users: [D.me.id], review_groups: [] as string[], status: 'pending', comment: '', may_decide: true });
  return [
    { kind: 'command', id: uuid(), connection_id: uuid(), channel: 1, source: 'terminal', command: 'systemctl restart nginx', redacted: false, asset_name: 'web-prod-01', account_username: 'root',
      policy: { id: uuid(), name: 'restarts-production', version: 1, action: 'review' }, created_at: D.iso(now - 40_000), expires_at: D.iso(now + 260_000), ...common(2) },
    { kind: 'command', id: uuid(), connection_id: uuid(), channel: 1, source: 'terminal', command: 'psql -c "VACUUM FULL orders"', redacted: false, asset_name: 'pg-orders-01', account_username: 'postgres',
      policy: { id: uuid(), name: 'dba-heavy-commands', version: 2, action: 'review' }, created_at: D.iso(now - 90_000), expires_at: D.iso(now + 150_000), ...common(1) },
    { kind: 'connection', id: uuid(), display_name: u(4).display_name, account_id: uuid(), account_username: 'Administrator', asset_name: 'dc-01', protocol: 'rdp', client_address: '10.20.4.31',
      policy_ids: [] as string[], created_at: D.iso(now - 20_000), expires_at: D.iso(now + 580_000), ...common(4) },
  ];
}

function fallback(r: Req): unknown {
  const op = findOperation(r.method, r.path);
  if (!op) return problem(404, 'NOT_FOUND', 'Not available in the demo');
  if (op.status === 204 || !op.schema) return new Response(null, { status: op.status === 200 ? 204 : op.status });
  const base = synth(op.schema);
  if (r.method !== 'GET' && base && typeof base === 'object' && !Array.isArray(base)) {
    // A create or update echoes what was sent, completed by the contract.
    return { ...base, ...r.body };
  }
  return base;
}

function handle(r: Req): unknown {
  for (const [method, re, h] of routes) {
    if (method !== r.method) continue;
    const m = re.exec(r.path);
    if (!m) continue;
    const out = h({ ...r, m });
    // Fields the fixture leaves out take the contract's defaults.
    const op = out instanceof Response ? undefined : findOperation(r.method, r.path);
    const base = op ? synth(op.schema) : undefined;
    if (base && typeof base === 'object' && !Array.isArray(base) && out && typeof out === 'object' && !Array.isArray(out)) return { ...base, ...out };
    return out;
  }
  return fallback({ ...r, m: [] as unknown as RegExpExecArray });
}

/** Replaces window.fetch for /api/v1; any other URL is refused. */
export function installFetch(): void {
  const original = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, location.href);
    if (url.origin === location.origin && !url.pathname.includes('/api/')) return original(input, init);
    const at = url.pathname.indexOf('/api/v1');
    if (url.origin !== location.origin || at < 0) return problem(403, 'DEMO', 'The demo makes no network request');
    let body: Record<string, unknown> = {};
    if (typeof init?.body === 'string') {
      try {
        body = JSON.parse(init.body) as Record<string, unknown>;
      } catch {
        body = {};
      }
    }
    const req: Req = { method: (init?.method ?? 'GET').toUpperCase(), path: url.pathname.slice(at + 7), params: url.searchParams, body, m: [] as unknown as RegExpExecArray };
    // A short, varying delay, as over a network.
    await new Promise((res) => setTimeout(res, 60 + Math.random() * 120));
    const out = handle(req);
    if (out instanceof Response) return out;
    if (out === undefined) return new Response(null, { status: 204 });
    return new Response(JSON.stringify(out), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
}

export { state as demoState };

/** The background tasks (ADR-0128), as a healthy installation shows them. */
/** The hosts' clock (ADR-0156): two hosts following the internal servers. */
function demoTimeSync() {
  const now = Date.now();
  return {
    default_pools: ['0.pool.ntp.org', '1.pool.ntp.org', '2.pool.ntp.org', '3.pool.ntp.org'],
    ...state.timeSync,
    hosts: [
      { node: 'bastion-a', reported_at: D.iso(now - 20_000), current: true, daemon: 'chrony', managed: true, synchronized: true, source: '10.20.0.10', offset_ms: 0.41 },
      { node: 'bastion-b', reported_at: D.iso(now - 45_000), current: true, daemon: 'chrony', managed: true, synchronized: true, source: '10.20.0.11', offset_ms: -1.7 },
    ],
  };
}

const NOTIFICATION_EVENTS: [string, string, boolean, boolean][] = [
  ['command_denied', 'security', false, false],
  ['command_alert', 'security', false, false],
  ['session_terminated', 'security', true, false],
  ['login_failures', 'security', false, false],
  ['panic', 'security', false, false],
  ['audit_export_failing', 'security', false, false],
  ['command_review_pending', 'approvals', false, true],
  ['connection_review_pending', 'approvals', false, true],
  ['access_request_created', 'approvals', false, false],
  ['review_decided', 'user', true, false],
  ['access_granted', 'user', true, false],
  ['access_denied', 'user', true, false],
  ['access_ending', 'user', true, false],
  ['access_expired', 'user', true, false],
];

function demoRules() {
  return NOTIFICATION_EVENTS.map(([event, group, subject, reviewers]) => ({
    event, group, subject_allowed: subject, reviewers_allowed: reviewers, enabled: true,
    to_subject: group === 'user', to_reviewers: reviewers, to_admins: group !== 'user' && !reviewers,
    users: [], groups: [], addresses: event === 'command_denied' ? ['soc@corp.example'] : [], custom: event === 'command_denied',
    ...state.notificationRules.get(event),
  }));
}

function demoOutbox() {
  const now = Date.now();
  return [
    { id: 'm-3', event: 'command_review_pending', recipient: 'bob@corp.example', subject: '[BastionOS] Commande à approuver', status: 'sent', attempts: 1, created_at: D.iso(now - 9 * 60_000), sent_at: D.iso(now - 9 * 60_000) },
    { id: 'm-2', event: 'command_denied', recipient: 'soc@corp.example', subject: '[BastionOS] Commande interdite bloquée', status: 'sent', attempts: 1, created_at: D.iso(now - 52 * 60_000), sent_at: D.iso(now - 52 * 60_000) },
    { id: 'm-1', event: 'access_ending', recipient: 'alice@corp.example', subject: '[BastionOS] Accès bientôt terminé', status: 'sent', attempts: 1, created_at: D.iso(now - 26 * 3_600_000), sent_at: D.iso(now - 26 * 3_600_000) },
  ];
}

function demoTasks() {
  const now = Date.now();
  const run = (name: string, every: number, ago: number, count: number, runs: number) => {
    const end = new Date(now - ago * 1000);
    return {
      name, every_seconds: every, ran: true, late: false,
      last_started_at: new Date(end.getTime() - 40).toISOString(), last_ended_at: end.toISOString(),
      last_outcome: 'ok', last_count: count, runs, failures: 0,
    };
  };
  return {
    items: [
      run('audit_checkpoints', 60, 12, 2, 20160),
      run('directory_sync', 60, 25, 0, 20160),
      run('lost_connections', 60, 31, 0, 20160),
      run('unreported_rotations', 60, 31, 0, 20160),
      run('command_review_expiry', 60, 44, 1, 20160),
      run('recording_text_index', 30, 8, 3, 40320),
      run('access_end_notice', 3600, 1500, 1, 336),
      run('module_grant_purge', 3600, 1500, 0, 336),
      run('update_check', 43200, 20000, 0, 28),
      run('usage_report', 86400, 30000, 1, 14),
      run('audit_retention', 86400, 30000, 0, 14),
      { name: 'recording_retention', every_seconds: 86400, ran: false, late: false, runs: 0, failures: 0 },
      run('asset_history_erasure', 60, 12, 0, 20160),
    ],
  };
}
