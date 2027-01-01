// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from './i18n';
import type { AuditEvent } from './inventory';
import type { Key } from './messages';
import { useAllAssets, useMembers, usePolicies } from './policies';
import { useSession } from './session';

/*
 * The audit journal in words: « Session ouverte », « Règle d'accès :
 * modification », with what it was about (the command, the file, the asset
 * by name) instead of the schema's technical name, which stays in a
 * tooltip. Names come from the lists the caller may read; an ID stays an ID
 * otherwise, shortened.
 */

/** The kind of an event: its schema without prefix and version (`session.started`). */
export function eventKind(schema: string): string {
  return schema.replace(/^bastionos\.audit\./, '').replace(/\/v\d+$/, '');
}

const KINDS: Record<string, Key> = {
  'auth.login.succeeded': 'aud.k.loginOk',
  'auth.login.failed': 'aud.k.loginFailed',
  'auth.logout': 'aud.k.logout',
  'auth.sign_in_review': 'aud.k.signInReview',
  'access.decision': 'aud.k.decision',
  'access.policy_ending': 'aud.k.policyEnding',
  'session.started': 'aud.k.sessionStarted',
  'session.ended': 'aud.k.sessionEnded',
  'session.terminated': 'aud.k.sessionTerminated',
  'session.command': 'aud.k.command',
  'session.command_review': 'aud.k.commandReview',
  'session.connection_review': 'aud.k.connectionReview',
  'session.commands.exported': 'aud.k.commandsExported',
  'session.monitor.started': 'aud.k.monitorStarted',
  'session.monitor.ended': 'aud.k.monitorEnded',
  'transfer.file': 'aud.k.transfer',
  'adhoc.run': 'aud.k.adhoc',
  'recording.replayed': 'aud.k.replayed',
  'recording.searched': 'aud.k.searched',
  'recording.exported': 'aud.k.recordingExported',
  'database_token.issued': 'aud.k.tokenIssued',
  'database_token.revoked': 'aud.k.tokenRevoked',
  checkpoint: 'aud.k.checkpoint',
  'installation.settings_changed': 'aud.k.installation',
  'installation.recording_storage_changed': 'aud.k.recordingStorage',
  'installation.recording_move': 'aud.k.recordingMove',
  'installation.branding_changed': 'aud.k.branding',
  'installation.radius_changed': 'aud.k.radius',
  'admin.audit_export.failing': 'aud.k.exportFailing',
  'admin.audit_export.recovered': 'aud.k.exportRecovered',
  'admin.audit_retention.purged': 'aud.k.auditPurged',
  'admin.recording_retention.purged': 'aud.k.recordingsPurged',
  'admin.asset_history.erased': 'aud.k.historyErased',
  'admin.recording_text.forgotten': 'aud.k.textForgotten',
  'access_workflow.request.approved': 'aud.k.requestApproved',
  'security_intelligence.finding.updated': 'aud.k.finding',
};

const RESOURCES: Record<string, Key> = {
  asset: 'aud.r.asset',
  asset_deletion_request: 'aud.r.deletionRequest',
  account: 'aud.r.account',
  access_policy: 'aud.r.accessPolicy',
  command_policy: 'aud.r.commandPolicy',
  masking_policy: 'aud.r.maskingPolicy',
  clipboard_policy: 'aud.r.clipboardPolicy',
  user: 'aud.r.user',
  member: 'aud.r.user',
  group: 'aud.r.group',
  group_member: 'aud.r.groupMember',
  role_binding: 'aud.r.roleBinding',
  custom_role: 'aud.r.customRole',
  organization: 'aud.r.organization',
  node: 'aud.r.node',
  directory: 'aud.r.directory',
  identity_provider: 'aud.r.identityProvider',
  api_token: 'aud.r.apiToken',
  ssh_key: 'aud.r.sshKey',
  secret: 'aud.r.secret',
  license: 'aud.r.license',
  user_mfa: 'aud.r.mfa',
  mfa: 'aud.r.mfa',
  supervision_link: 'aud.r.supervision',
  connector: 'aud.r.connector',
  relay: 'aud.r.relay',
  zone: 'aud.r.zone',
  accounts: 'aud.r.account',
  assets: 'aud.r.asset',
  asset_import: 'aud.r.asset',
};

const ACTIONS: Record<string, Key> = {
  create: 'aud.a.create',
  update: 'aud.a.update',
  delete: 'aud.a.delete',
  disable: 'aud.a.disable',
  enable: 'aud.a.enable',
  rotate: 'aud.a.rotate',
  remove_asset: 'aud.a.removeAsset',
  approve: 'aud.a.approve',
  deny: 'aud.a.deny',
  cancel: 'aud.a.cancel',
};

export interface EventWords {
  /** What happened, in words. */
  what: string;
  /** What it was about: a command, a file, an asset, the fields changed. */
  detail: string;
  /** Who did it, by name. */
  actor: string;
  /** The schema, for a tooltip. */
  schema: string;
  /** `bad` for a failure, `hi` for a deletion, '' otherwise. */
  tone: string;
}

const str = (v: unknown) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '');

/** Turns events into words, naming assets, rules and members the caller may read. */
export function useEventWords(): (ev: AuditEvent) => EventWords {
  const t = useT();
  const { org, permissions } = useSession();
  const id = org?.id ?? '';
  const assets = useAllAssets(id, id !== '' && permissions.has('assets:read')).data?.items;
  const rules = usePolicies(id, id !== '' && permissions.has('policies:read')).data?.items;
  const members = useMembers(id, id !== '' && permissions.has('members:read')).data?.items;
  const names = new Map<string, string>();
  for (const a of assets ?? []) names.set(a.id, a.name);
  for (const p of rules ?? []) names.set(p.id, p.name);
  for (const m of members ?? []) names.set(m.id, m.username);
  const name = (v: string | undefined) => (v ? (names.get(v) ?? v.slice(0, 8)) : '');

  return (ev) => {
    const e = ev.envelope;
    const data = (e.data ?? {}) as Record<string, unknown>;
    const target = (e.target ?? {}) as Record<string, string>;
    const kind = eventKind(e.schema);
    const failed = e.outcome === 'failure';
    const action = str(data.action);
    const tone = failed ? 'bad' : action === 'delete' ? 'hi' : '';
    const join = (...xs: string[]) => xs.filter(Boolean).join(' · ');
    const where = join(str(target.protocol || data.protocol), name(target.asset_id) || str(target.display));
    let what = KINDS[kind] ? t(KINDS[kind]) : kind;
    let detail = '';
    switch (kind) {
      case 'admin.change': {
        const res = str(data.resource);
        const r = RESOURCES[res] ? t(RESOURCES[res]) : res.replaceAll('_', ' ');
        const a = ACTIONS[action] ? t(ACTIONS[action]) : action.replaceAll('_', ' ');
        what = a ? `${r} : ${a}` : r;
        const fields = Array.isArray(data.fields) ? (data.fields as unknown[]).map(String).join(', ') : '';
        // What was deleted is in no list any more: the event names it.
        detail = join(names.get(str(data.resource_id)) ?? (str(data.name) || name(str(data.resource_id)) || str(target.display)), fields);
        if (action === 'delete' && res === 'asset' && data.history === 'erasing') detail = join(detail, t('aud.historyToErase'));
        if (res === 'asset_deletion_request') detail = join(str(data.asset), str(data.comment) || str(data.reason));
        if (action === 'remove_asset') detail = join(detail, str(data.asset));
        break;
      }
      case 'admin.asset_history.erased':
        detail = str(data.name);
        break;
      case 'auth.login.succeeded':
        detail = join(str(data.method), str(data.source_ip));
        break;
      case 'auth.login.failed':
        detail = join(str(data.username), str(data.reason), str(data.source_ip));
        break;
      case 'access.decision':
        what = t(data.allowed === false || data.decision === 'deny' || failed ? 'aud.k.denied' : 'aud.k.granted');
        detail = join(where, str(data.reason));
        break;
      case 'session.started':
      case 'session.ended':
        detail = join(where, str(data.reason));
        break;
      case 'session.terminated':
      case 'session.monitor.started':
      case 'session.monitor.ended':
        detail = join(name(str(data.user_id)), str(data.reason));
        break;
      case 'session.command':
        if (failed) what = t('aud.k.commandRefused');
        detail = str(data.command);
        break;
      case 'adhoc.run':
        detail = str(data.command);
        break;
      case 'transfer.file':
        what = `${t('aud.k.transfer')} : ${str(data.operation)}`;
        detail = join(str(data.path), str(data.target_path));
        // The other side of a copy between two assets.
        if (data.copy_path) detail += ` ${data.operation === 'upload' ? '←' : '→'} ${str(data.copy_asset)}:${str(data.copy_path)}`;
        break;
      case 'recording.replayed':
      case 'recording.exported':
        detail = name(str(data.user_id));
        break;
      case 'recording.searched':
        detail = str(data.q);
        break;
      case 'database_token.issued':
      case 'database_token.revoked':
        detail = join(str(data.account) && str(data.asset) ? `${str(data.account)}@${str(data.asset)}` : '', str(data.protocol));
        break;
      case 'access.policy_ending':
        detail = str(data.name) || name(target.access_policy_id);
        break;
      default:
        if (kind.startsWith('session.share.')) what = `${t('aud.k.share')} : ${kind.slice('session.share.'.length).replaceAll('_', ' ')}`;
        else if (kind.startsWith('panic.')) what = `${t('aud.k.panic')} : ${kind.slice('panic.'.length).replaceAll('_', ' ')}`;
    }
    return { what, detail, actor: e.actor.display ?? e.actor.type, schema: e.schema, tone };
  };
}
