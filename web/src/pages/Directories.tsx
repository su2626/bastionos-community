// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { GroupCombo } from '../components/GroupCombo';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import {
  FLAVOR_DEFAULTS,
  INTERVALS,
  useDeleteDirectory,
  useDirectories,
  useDirectoryGroups,
  useMapGroup,
  useNewDirectory,
  useRunSync,
  useSetBindSecret,
  useSyncs,
  useTestDirectory,
  useUpdateDirectory,
  type Directory,
  type DirectoryDeletion,
  type DirectorySync,
  createBody,
  guarded,
  splitFailure,
  updateBody,
  type Fields,
} from '../lib/directories';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

/*
 * Directories (ADR-0029): LDAP and Active Directory users and groups brought
 * into the organization. A directory is configured once, tested, previewed,
 * then synchronized on demand or on a schedule. Its groups are searched and
 * paged on the server: a directory with hundreds of groups stays readable.
 */

function usePerms() {
  const { org, permissions } = useSession();
  return {
    org: org?.id ?? '',
    write: permissions.has('directories:write') || permissions.has('installation:organizations:write'),
  };
}

/** The stable codes of a failed run or test, in words; the server's own text follows. */
const FAILURES: Record<string, Key> = {
  NO_BIND_SECRET: 'dir.err.NO_BIND_SECRET',
  BIND_FAILED: 'dir.err.BIND_FAILED',
  TLS_FAILED: 'dir.err.TLS_FAILED',
  UNREACHABLE: 'dir.err.UNREACHABLE',
  SEARCH_FAILED: 'dir.err.SEARCH_FAILED',
  TOO_MANY_ENTRIES: 'dir.err.TOO_MANY_ENTRIES',
  SECRETS_UNAVAILABLE: 'dir.err.SECRETS_UNAVAILABLE',
  TIMEOUT: 'dir.err.TIMEOUT',
  MASS_DISABLE: 'dir.err.MASS_DISABLE',
  EMPTY_RESULT: 'dir.err.EMPTY_RESULT',
};

/** The conflicts a run records, in words. */
const CONFLICTS: Record<string, Key> = {
  MISSING_ID: 'dir.cf.MISSING_ID',
  DUPLICATE_ID: 'dir.cf.DUPLICATE_ID',
  INVALID_USERNAME: 'dir.cf.INVALID_USERNAME',
  DUPLICATE_USERNAME: 'dir.cf.DUPLICATE_USERNAME',
  USERNAME_TAKEN: 'dir.cf.USERNAME_TAKEN',
  USERNAME_CHANGED: 'dir.cf.USERNAME_CHANGED',
  INVALID_GROUP_NAME: 'dir.cf.INVALID_GROUP_NAME',
  GROUP_NAME_TAKEN: 'dir.cf.GROUP_NAME_TAKEN',
  LAST_ADMIN: 'dir.cf.LAST_ADMIN',
};

function Failure({ error }: { error: string }) {
  const t = useT();
  const { code, message } = splitFailure(error);
  const k = FAILURES[code];
  return (
    <p role="alert" className="callout bad">
      {k ? t(k) : code}
      {message && <span className="d"> · {message}</span>}
    </p>
  );
}

function Interval({ minutes }: { minutes: number }) {
  const t = useT();
  if (minutes === 0) return <>{t('dir.manual')}</>;
  if (minutes % 60 === 0) return <>{t('dir.everyHours', { n: minutes / 60 })}</>;
  return <>{t('dir.everyMinutes', { n: minutes })}</>;
}

function IntervalSelect({ id, value, onChange, disabled }: { id: string; value: number; onChange: (n: number) => void; disabled?: boolean }) {
  const t = useT();
  // A value set through the API outside the offered list stays selectable.
  const values: number[] = INTERVALS.includes(value as (typeof INTERVALS)[number]) ? [...INTERVALS] : [...INTERVALS, value].sort((a, b) => a - b);
  return (
    <select id={id} className="box" value={value} disabled={disabled} onChange={(e) => { onChange(Number(e.target.value)); }}>
      {values.map((n) => (
        <option key={n} value={n}>
          {n === 0 ? t('dir.manual') : n % 60 === 0 ? t('dir.everyHours', { n: n / 60 }) : t('dir.everyMinutes', { n })}
        </option>
      ))}
    </select>
  );
}

const ATTRIBUTES = [
  ['id_attribute', 'dir.idAttr'],
  ['username_attribute', 'dir.usernameAttr'],
  ['display_name_attribute', 'dir.displayNameAttr'],
  ['email_attribute', 'dir.emailAttr'],
  ['group_name_attribute', 'dir.groupNameAttr'],
  ['member_attribute', 'dir.memberAttr'],
] as const satisfies readonly (readonly [keyof Fields, Key])[];

const EMPTY: Fields = {
  name: '',
  flavor: 'active_directory',
  url: '',
  fallback_urls: '',
  start_tls: false,
  ca_pem: '',
  bind_dn: '',
  user_base_dn: '',
  user_filter: '',
  group_base_dn: '',
  group_filter: '',
  id_attribute: '',
  username_attribute: '',
  display_name_attribute: '',
  email_attribute: '',
  group_name_attribute: '',
  member_attribute: '',
  create_groups: true,
  sync_interval_minutes: 60,
};

function fieldsOf(d: Directory): Fields {
  return {
    name: d.name,
    flavor: d.flavor,
    url: d.url,
    fallback_urls: d.fallback_urls.join('\n'),
    start_tls: d.start_tls,
    ca_pem: d.ca_pem,
    bind_dn: d.bind_dn,
    user_base_dn: d.user_base_dn,
    user_filter: d.user_filter,
    group_base_dn: d.group_base_dn,
    group_filter: d.group_filter,
    id_attribute: d.id_attribute,
    username_attribute: d.username_attribute,
    display_name_attribute: d.display_name_attribute,
    email_attribute: d.email_attribute,
    group_name_attribute: d.group_name_attribute,
    member_attribute: d.member_attribute,
    create_groups: d.create_groups,
    sync_interval_minutes: d.sync_interval_minutes,
  };
}

/**
 * The settings of a directory. Creating one, the filters and attribute names
 * show the flavor's defaults as placeholders and may stay empty; plain
 * ldap:// always runs StartTLS, since the server refuses plaintext.
 */
function DirectoryForm({
  initial,
  editing,
  busy,
  locked,
  password,
  onPassword,
  onSubmit,
  onCancel,
  submitLabel,
}: {
  initial: Fields;
  editing: boolean;
  busy: boolean;
  locked: boolean;
  password?: string;
  onPassword?: (p: string) => void;
  onSubmit: (f: Fields) => void;
  onCancel: () => void;
  submitLabel: string;
}) {
  const t = useT();
  const [f, setF] = useState(initial);
  const set = <K extends keyof Fields>(k: K, v: Fields[K]) => { setF((x) => ({ ...x, [k]: v })); };
  const defaults = FLAVOR_DEFAULTS[f.flavor];
  const plain = f.url.trim().toLowerCase().startsWith('ldap://');
  const text = (k: keyof Fields & keyof typeof defaults | 'group_base_dn', label: Key) => (
    <>
      <label htmlFor={`dir-${k}`} className="d">{t(label)}</label>
      <input
        id={`dir-${k}`}
        className="box"
        spellCheck={false}
        disabled={locked}
        maxLength={2048}
        required={editing && k !== 'group_base_dn'}
        placeholder={k === 'group_base_dn' ? f.user_base_dn || t('dir.sameAsUsers') : defaults[k]}
        value={f[k]}
        onChange={(e) => { set(k, e.target.value); }}
      />
    </>
  );
  return (
    <form className="form" onSubmit={(e) => { e.preventDefault(); onSubmit(f); }} aria-label={submitLabel}>
      <label htmlFor="dir-name" className="d">{t('dir.name')}</label>
      <input id="dir-name" className="box" required autoFocus={!editing} maxLength={128} disabled={locked} placeholder="Corp" value={f.name} onChange={(e) => { set('name', e.target.value); }} />
      <label htmlFor="dir-flavor" className="d">{t('dir.flavor')}</label>
      <select id="dir-flavor" className="box" disabled={locked || editing} value={f.flavor} onChange={(e) => { set('flavor', e.target.value === 'openldap' ? 'openldap' : 'active_directory'); }}>
        <option value="active_directory">Active Directory</option>
        <option value="openldap">OpenLDAP</option>
      </select>
      <label htmlFor="dir-url" className="d">{t('dir.url')}</label>
      <input
        id="dir-url"
        className="box"
        required
        spellCheck={false}
        maxLength={520}
        pattern="[Ll][Dd][Aa][Pp][Ss]?://[^\s/?#]+"
        disabled={locked}
        placeholder={f.flavor === 'active_directory' ? 'ldaps://dc1.corp.example' : 'ldaps://ldap.corp.example'}
        value={f.url}
        onChange={(e) => { set('url', e.target.value); }}
      />
      <span />
      <span className="f">{plain ? t('dir.startTls') : t('dir.tlsHint')}</span>
      <label htmlFor="dir-fallbacks" className="d">{t('dir.fallbacks')}</label>
      <textarea
        id="dir-fallbacks"
        className="box"
        rows={2}
        spellCheck={false}
        maxLength={2100}
        disabled={locked}
        placeholder={f.flavor === 'active_directory' ? 'ldaps://dc2.corp.example' : 'ldaps://ldap2.corp.example'}
        value={f.fallback_urls}
        onChange={(e) => { set('fallback_urls', e.target.value); }}
      />
      <span />
      <span className="f">{t('dir.fallbacksHint')}</span>
      <label htmlFor="dir-ca" className="d">{t('dir.ca')}</label>
      <textarea
        id="dir-ca"
        className="box"
        rows={3}
        spellCheck={false}
        maxLength={65536}
        disabled={locked}
        placeholder={t('dir.caHint')}
        value={f.ca_pem}
        onChange={(e) => { set('ca_pem', e.target.value); }}
      />
      <label htmlFor="dir-bind" className="d">{t('dir.bindDn')}</label>
      <input
        id="dir-bind"
        className="box"
        required
        spellCheck={false}
        maxLength={1024}
        disabled={locked}
        placeholder={f.flavor === 'active_directory' ? 'CN=svc-bastion,OU=Services,DC=corp,DC=example' : 'cn=bastion,ou=services,dc=corp,dc=example'}
        value={f.bind_dn}
        onChange={(e) => { set('bind_dn', e.target.value); }}
      />
      {onPassword && (
        <>
          <label htmlFor="dir-pw" className="d">{t('dir.bindPassword')}</label>
          <input id="dir-pw" className="box" type="password" autoComplete="new-password" maxLength={1024} value={password ?? ''} onChange={(e) => { onPassword(e.target.value); }} />
          <span />
          <span className="f">{t('dir.bindPasswordHint')}</span>
        </>
      )}
      <label htmlFor="dir-user_base_dn" className="d">{t('dir.userBase')}</label>
      <input
        id="dir-user_base_dn"
        className="box"
        required
        spellCheck={false}
        maxLength={1024}
        disabled={locked}
        placeholder="DC=corp,DC=example"
        value={f.user_base_dn}
        onChange={(e) => { set('user_base_dn', e.target.value); }}
      />
      {text('user_filter', 'dir.userFilter')}
      {text('group_base_dn', 'dir.groupBase')}
      {text('group_filter', 'dir.groupFilter')}
      <details className="full">
        <summary className="d">{t('dir.attributes')}</summary>
        <div className="form">
          {ATTRIBUTES.map(([k, label]) => (
            <span key={k} style={{ display: 'contents' }}>{text(k, label)}</span>
          ))}
        </div>
      </details>
      <label htmlFor="dir-interval" className="d">{t('dir.schedule')}</label>
      <IntervalSelect id="dir-interval" value={f.sync_interval_minutes} disabled={locked} onChange={(n) => { set('sync_interval_minutes', n); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={f.create_groups} disabled={locked} onChange={(e) => { set('create_groups', e.target.checked); }} />
        {t('dir.createGroups')}
      </label>
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy}>{submitLabel} ↵</button>
        <button className="btn" type="button" onClick={onCancel}>{t('common.cancel')}</button>
      </div>
    </form>
  );
}

function NewDirectory({ org, onDone }: { org: string; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useNewDirectory(org);
  const [password, setPassword] = useState('');
  // Set once the directory exists: a retry then only stores the password.
  const [made, setMade] = useState<string | undefined>();
  return (
    <section className="pn" aria-label={t('dir.new')}>
      <div className="sec"><b>{t('dir.new')}</b></div>
      <DirectoryForm
        initial={EMPTY}
        editing={false}
        busy={create.isPending}
        locked={made !== undefined || create.isPending}
        password={password}
        onPassword={setPassword}
        submitLabel={made !== undefined ? t('dir.savePassword') : t('common.create')}
        onCancel={() => { onDone(made); }}
        onSubmit={(f) => {
          create.mutate({ body: createBody(f), password, existing: made, made: setMade }, { onSuccess: (id) => { onDone(id); } });
        }}
      />
      {create.isError && (
        <>
          {made !== undefined && <p className="bad pad">{t('dir.madeNoPassword')}</p>}
          <ErrorLine error={create.error} />
        </>
      )}
    </section>
  );
}

function Counts({ run }: { run: DirectorySync }) {
  const t = useT();
  const c = run.counts;
  const rows: [Key, number][] = [
    ['dir.c.users', c.users_seen],
    ['dir.c.groups', c.groups_seen],
    ['dir.c.created', c.created],
    ['dir.c.updated', c.updated],
    ['dir.c.disabled', c.disabled],
    ['dir.c.enabled', c.enabled],
    ['dir.c.groupsCreated', c.groups_created],
    ['dir.c.groupsLinked', c.groups_linked],
    ['dir.c.added', c.members_added],
    ['dir.c.removed', c.members_removed],
    ['dir.c.conflicts', c.conflicts],
  ];
  return (
    <div className="kv dir-counts">
      {rows.map(([k, n]) => (
        <span key={k} style={{ display: 'contents' }}>
          <span className="d">{t(k)}</span>
          <span className={n > 0 && (k === 'dir.c.disabled' || k === 'dir.c.conflicts') ? 'hi' : undefined}>{n}</span>
        </span>
      ))}
    </div>
  );
}

/** What a run did, or would do for a preview, with its conflicts. */
function RunView({ run }: { run: DirectorySync }) {
  const t = useT();
  const fmt = useDateFormat();
  const [all, setAll] = useState(false);
  const shown = all ? run.conflicts : run.conflicts.slice(0, 10);
  return (
    <div className="dir-run" aria-label={t('dir.lastRun')}>
      <p>
        <span className={run.status === 'ok' ? 'st st-go' : 'st st-off'}>{run.status === 'ok' ? t('dir.ok') : t('dir.failed')}</span>{' '}
        {run.dry_run && <span className="tag">{t('dir.preview')}</span>}{' '}
        <span className="d">
          {fmt.dateTime(run.started_at)} · {run.trigger === 'schedule' ? t('dir.bySchedule') : t('dir.byHand')}
        </span>
      </p>
      {run.error && <Failure error={run.error} />}
      {run.status === 'ok' && <Counts run={run} />}
      {run.conflicts.length > 0 && (
        <>
          <p className="d pad-top">
            {run.counts.conflicts > run.conflicts.length
              ? t('dir.conflictsFirst', { n: run.conflicts.length, total: run.counts.conflicts })
              : t('dir.conflicts', { n: run.conflicts.length })}
          </p>
          <ul className="dir-conflicts">
            {shown.map((c, i) => {
              const k = CONFLICTS[c.code];
              return (
                // Conflicts have no identity of their own: the same subject may come back with another code.
                <li key={`${c.code}${c.subject}${String(i)}`}>
                  <span className="hi">{k ? t(k) : c.code}</span> <span className="d" title={c.subject}>{c.subject}</span>
                </li>
              );
            })}
          </ul>
          {run.conflicts.length > shown.length && (
            <button type="button" className="btn" onClick={() => { setAll(true); }}>{t('dir.showAll', { n: run.conflicts.length })}</button>
          )}
        </>
      )}
    </div>
  );
}

function SyncTab({ dir, write }: { dir: Directory; write: boolean }) {
  const t = useT();
  const { org } = usePerms();
  const test = useTestDirectory(org);
  const run = useRunSync(org);
  const latest = useSyncs(org, dir.id, undefined);
  const shown = run.data ?? latest.data?.items[0];
  const active = dir.status === 'active';
  const go = (body: { dry_run?: boolean; force?: boolean }) => { test.reset(); run.mutate({ id: dir.id, ...body }); };
  return (
    <div className="pad">
      {!dir.has_bind_secret && <p className="callout">{t('dir.noPasswordYet')}</p>}
      {write && (
        <div className="actions">
          <button type="button" className="btn" disabled={test.isPending || run.isPending} onClick={() => { run.reset(); test.mutate(dir.id); }}>
            {t('dir.test')}
          </button>
          <button type="button" className="btn" disabled={!active || run.isPending} onClick={() => { go({ dry_run: true }); }}>
            {t('dir.previewRun')}
          </button>
          <button type="button" className="btn pri" disabled={!active || run.isPending} onClick={() => { go({}); }}>
            {t('dir.run')}
          </button>
          {shown && shown.status === 'failed' && guarded(shown.error) && (
            <DeleteButton label={t('dir.force')} confirm={t('dir.forceConfirm')} busy={run.isPending} onDelete={() => { go({ force: true }); }} />
          )}
          {(test.isPending || run.isPending) && <span className="d" role="status">{t('dir.running')} <span className="cur" /></span>}
        </div>
      )}
      {!active && <p className="f pad-top">{t('dir.disabledHint')}</p>}
      {test.data && (
        test.data.ok ? (
          <p className="callout pad-top" role="status">{t('dir.testOk', { users: test.data.users ?? 0, groups: test.data.groups ?? 0 })}</p>
        ) : (
          <Failure error={`${test.data.error ?? ''}: ${test.data.message ?? ''}`} />
        )
      )}
      {test.isError && <ErrorLine error={test.error} />}
      {run.isError && <ErrorLine error={run.error} />}
      <div className="sec pad-top"><b>{run.data ? (run.data.dry_run ? t('dir.previewResult') : t('dir.runResult')) : t('dir.lastRun')}</b></div>
      {latest.isPending && !run.data ? <Loading /> : shown ? <RunView key={shown.id} run={shown} /> : <p className="f">{t('dir.neverRan')}</p>}
    </div>
  );
}

function HistoryTab({ dir }: { dir: Directory }) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = usePerms();
  const [cursors, setCursors] = useState<string[]>([]);
  const page = useSyncs(org, dir.id, cursors[cursors.length - 1]);
  const [open, setOpen] = useState<string | null>(null);
  const items = page.data?.items ?? [];
  const next = page.data?.next_cursor;
  const opened = items.find((r) => r.id === open);
  return (
    <>
      {page.isError && <ErrorLine error={page.error} />}
      <div className={opened ? 'idn-split' : undefined}>
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('dir.when')}</th>
                <th>{t('assets.state')}</th>
                <th>{t('dir.kind')}</th>
                <th className="num">{t('dir.c.created')}</th>
                <th className="num">{t('dir.c.disabled')}</th>
                <th className="num">{t('dir.c.added')}</th>
                <th className="num">{t('dir.c.removed')}</th>
                <th className="num">{t('dir.c.conflicts')}</th>
              </tr>
            </thead>
            <tbody>
              {page.data && items.length === 0 && (
                <tr><td colSpan={8} className="empty">{t('dir.neverRan')}</td></tr>
              )}
              {items.map((r) => (
                <tr key={r.id} className={`row${r.id === open ? ' sel' : ''}`} aria-selected={r.id === open} onClick={() => { setOpen(r.id === open ? null : r.id); }}>
                  <td>
                    <a href={`#run-${r.id}`} onClick={(e) => { e.preventDefault(); setOpen(r.id === open ? null : r.id); }}>{fmt.dateTime(r.started_at)}</a>
                  </td>
                  <td>
                    {r.status === 'ok' ? <span className="st st-go">{t('dir.ok')}</span> : <span className="st st-off" title={r.error}>{splitFailure(r.error).code}</span>}
                  </td>
                  <td>
                    {r.dry_run ? t('dir.preview') : t('dir.realRun')} <span className="d">{r.trigger === 'schedule' ? t('dir.bySchedule') : t('dir.byHand')}</span>
                  </td>
                  <td className="num">{r.counts.created}</td>
                  <td className="num">{r.counts.disabled}</td>
                  <td className="num">{r.counts.members_added}</td>
                  <td className="num">{r.counts.members_removed}</td>
                  <td className="num">{r.counts.conflicts}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {opened && (
          <section className="pn idn-panel" aria-label={t('dir.runDetail')}>
            <div className="sec">
              <b>{t('dir.runDetail')}</b>
              <span className="r"><button type="button" className="btn" aria-label={t('common.close')} onClick={() => { setOpen(null); }}>×</button></span>
            </div>
            <RunView run={opened} />
          </section>
        )}
      </div>
      <div className="actions pad-top pad">
        <button type="button" className="btn" aria-label={t('assign.prev')} disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
        <button type="button" className="btn" aria-label={t('assign.next')} disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
      </div>
    </>
  );
}

/**
 * The directory's groups, 50 at a time, searched on the server. Each one is
 * mapped to a BastionOS group through a search field, so hundreds of groups
 * on either side stay workable.
 */
function GroupsTab({ dir, write }: { dir: Directory; write: boolean }) {
  const t = useT();
  const { org } = usePerms();
  const [q, setQ] = useState('');
  const [unmapped, setUnmapped] = useState(false);
  const [cursors, setCursors] = useState<string[]>([]);
  const debounced = useDebounced(q.trim(), 250);
  const cursor = cursors[cursors.length - 1];
  const page = useDirectoryGroups(org, dir.id, {
    ...(debounced ? { q: debounced } : {}),
    ...(unmapped ? { unmapped: true } : {}),
    ...(cursor ? { cursor } : {}),
  });
  const map = useMapGroup(org, dir.id);
  const items = page.data?.items ?? [];
  const next = page.data?.next_cursor;
  const reset = () => { setCursors([]); };
  return (
    <>
      <div className="pad">
        <p className="callout">{dir.create_groups ? t('dir.groupsHintCreate') : t('dir.groupsHint')}</p>
      </div>
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input value={q} maxLength={200} placeholder={t('dir.filterGroups')} aria-label={t('dir.filterGroups')} onChange={(e) => { setQ(e.target.value); reset(); }} />
        <label className="check">
          <input type="checkbox" checked={unmapped} onChange={(e) => { setUnmapped(e.target.checked); reset(); }} />
          {t('dir.unmappedOnly')}
        </label>
      </div>
      {page.isError && <ErrorLine error={page.error} />}
      {map.isError && <ErrorLine error={map.error} />}
      {page.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('dir.dirGroup')}</th>
                <th>{t('dir.bastionGroup')}</th>
                <th className="num">{t('dir.members')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr><td colSpan={3} className="empty">{dir.last_success_at ? t('dir.noGroup') : t('dir.noGroupYet')}</td></tr>
              )}
              {items.map((g) => (
                <tr key={g.id}>
                  <td title={g.dn}>
                    <span className="b">{g.name}</span>
                    {!g.present && <span className="tag">{t('dir.gone')}</span>}
                  </td>
                  <td>
                    {write ? (
                      <span className="dir-map">
                        <GroupCombo
                          org={org}
                          id={`map-${g.id}`}
                          label={t('dir.mapTo', { name: g.name })}
                          placeholder={t('dir.notMapped')}
                          disabled={map.isPending}
                          value={g.group_id}
                          valueLabel={g.group_name}
                          onPick={(id) => { if (id !== g.group_id) map.mutate({ id: g.id, group: id }); }}
                        />
                        {g.group_id && (
                          <button type="button" className="btn" aria-label={t('dir.unmap', { name: g.name })} title={t('dir.unmapHint')} disabled={map.isPending} onClick={() => { map.mutate({ id: g.id, group: undefined }); }}>
                            ×
                          </button>
                        )}
                      </span>
                    ) : (
                      g.group_name ?? <span className="d">{t('dir.notMapped')}</span>
                    )}
                  </td>
                  <td className="num">{g.members}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="actions pad-top pad">
        <button type="button" className="btn" aria-label={t('assign.prev')} disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
        <button type="button" className="btn" aria-label={t('assign.next')} disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
      </div>
    </>
  );
}

function SettingsTab({ dir, write, onDeleted }: { dir: Directory; write: boolean; onDeleted: (r: DirectoryDeletion) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = usePerms();
  const update = useUpdateDirectory(org);
  const del = useDeleteDirectory(org);
  const secret = useSetBindSecret(org);
  const [, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const [pw, setPw] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  if (editing) {
    return (
      <div className="pad">
        <DirectoryForm
          initial={fieldsOf(dir)}
          editing
          busy={update.isPending}
          locked={update.isPending}
          submitLabel={t('common.save')}
          onCancel={() => { setEditing(false); update.reset(); }}
          onSubmit={(f) => {
            update.mutate({ id: dir.id, body: updateBody(f) }, {
              // Another server or account: its password is asked at once.
              onSuccess: (d) => { setEditing(false); if (dir.has_bind_secret && !d.has_bind_secret) { setSaved(false); setPw(''); } },
            });
          }}
        />
        {update.isError && <ErrorLine error={update.error} />}
      </div>
    );
  }
  return (
    <div className="pad">
      <div className="kv">
        <span>{t('dir.flavor')}</span>
        <span>{dir.flavor === 'active_directory' ? 'Active Directory' : 'OpenLDAP'}</span>
        <span>{t('dir.url')}</span>
        <span className="b">{dir.url}{dir.start_tls ? ' · StartTLS' : ''}</span>
        {dir.fallback_urls.length > 0 && (
          <>
            <span>{t('dir.fallbacks')}</span>
            <span className="b">{dir.fallback_urls.join(' · ')}</span>
          </>
        )}
        <span>{t('dir.ca')}</span>
        <span>{dir.ca_pem ? t('dir.caPinned') : t('dir.caSystem')}</span>
        <span>{t('dir.bindDn')}</span>
        <span>{dir.bind_dn}</span>
        <span>{t('dir.bindPassword')}</span>
        <span>{dir.has_bind_secret ? t('dir.passwordSet') : <span className="hi">{t('dir.passwordMissing')}</span>}</span>
        <span>{t('dir.userBase')}</span>
        <span>{dir.user_base_dn}</span>
        <span>{t('dir.userFilter')}</span>
        <span>{dir.user_filter}</span>
        <span>{t('dir.groupBase')}</span>
        <span>{dir.group_base_dn}</span>
        <span>{t('dir.groupFilter')}</span>
        <span>{dir.group_filter}</span>
        {ATTRIBUTES.map(([k, label]) => (
          <span key={k} style={{ display: 'contents' }}>
            <span>{t(label)}</span>
            <span>{dir[k]}</span>
          </span>
        ))}
        <span>{t('dir.schedule')}</span>
        <span><Interval minutes={dir.sync_interval_minutes} /></span>
        <span>{t('dir.createGroupsShort')}</span>
        <span>{dir.create_groups ? t('common.yes') : t('common.no')}</span>
        <span>{t('idn.created')}</span>
        <span>{fmt.dateTime(dir.created_at)}</span>
      </div>
      {write && (
        <>
          {pw === null ? (
            <div className="actions pad-top">
              <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('dir.edit')}</button>
              <button type="button" className="btn" onClick={() => { setSaved(false); setPw(''); }}>
                {dir.has_bind_secret ? t('dir.changePassword') : t('dir.setPassword')}
              </button>
              {saved && <span className="d" role="status">{t('dir.passwordSaved')}</span>}
            </div>
          ) : (
            <form
              className="form pad-top"
              aria-label={t('dir.setPassword')}
              onSubmit={(e) => {
                e.preventDefault();
                secret.mutate({ id: dir.id, password: pw }, { onSuccess: () => { setPw(null); setSaved(true); } });
              }}
            >
              {update.isSuccess && !dir.has_bind_secret && <p className="full callout">{t('common.secretAgain')}</p>}
              <label htmlFor="dir-newpw" className="d">{t('dir.bindPassword')}</label>
              <input id="dir-newpw" className="box" type="password" autoComplete="new-password" required autoFocus maxLength={1024} value={pw} onChange={(e) => { setPw(e.target.value); }} />
              <div className="full actions">
                <button type="submit" className="btn pri" disabled={secret.isPending}>{t('common.save')} ↵</button>
                <button type="button" className="btn" onClick={() => { setPw(null); secret.reset(); }}>{t('common.cancel')}</button>
              </div>
              {secret.isError && <div className="full"><ErrorLine error={secret.error} /></div>}
            </form>
          )}
          <div className="actions pad-top danger">
            <span className="d">{t('dir.manage')}</span>
            <button
              type="button"
              className="btn"
              disabled={update.isPending}
              onClick={() => { update.mutate({ id: dir.id, body: { status: dir.status === 'active' ? 'disabled' : 'active' } }); }}
            >
              {dir.status === 'active' ? t('idn.disable') : t('idn.enable')}
            </button>
            <DeleteButton
              label={t('common.delete')}
              confirm={dir.synchronized && dir.active_users > 0 ? t('dir.deleteUsedConfirm', { n: dir.active_users }) : t('dir.deleteConfirm')}
              busy={del.isPending}
              onDelete={() => { del.mutate(dir.id, { onSuccess: (r) => { onDeleted(r); setParams({}, { replace: true }); } }); }}
            />
          </div>
          <p className="f">{dir.synchronized ? t('dir.keptHint', { n: dir.active_users }) : t('dir.deleteHint')}</p>
          {update.isError && <ErrorLine error={update.error} />}
          {del.isError && <ErrorLine error={del.error} />}
        </>
      )}
    </div>
  );
}

type Tab = 'sync' | 'groups' | 'history' | 'settings';
const TABS: readonly [Tab, Key][] = [
  ['sync', 'dir.tabSync'],
  ['groups', 'dir.tabGroups'],
  ['history', 'dir.tabHistory'],
  ['settings', 'dir.tabSettings'],
];

function DirectoryView({ dir, write, onDeleted }: { dir: Directory; write: boolean; onDeleted: (r: DirectoryDeletion) => void }) {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const raw = params.get('tab');
  const tab: Tab = TABS.some(([k]) => k === raw) ? (raw as Tab) : 'sync';
  return (
    <section aria-label={dir.name}>
      <div className="filter">
        <span className="tabs" role="group" aria-label={dir.name}>
          {TABS.map(([k, label]) => (
            <button key={k} type="button" className={`tab${tab === k ? ' on' : ''}`} aria-pressed={tab === k} onClick={() => { setParams({ d: dir.id, ...(k === 'sync' ? {} : { tab: k }) }, { replace: true }); }}>
              {t(label)}
            </button>
          ))}
        </span>
      </div>
      {tab === 'sync' && <SyncTab dir={dir} write={write} />}
      {tab === 'groups' && <GroupsTab dir={dir} write={write} />}
      {tab === 'history' && <HistoryTab dir={dir} />}
      {tab === 'settings' && <SettingsTab dir={dir} write={write} onDeleted={onDeleted} />}
    </section>
  );
}

export function DirectoriesPage() {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const list = useDirectories(p.org, p.org !== '');
  const items = list.data?.items ?? [];
  const creating = params.get('new') === '1' && p.write;
  const selected = items.find((d) => d.id === params.get('d')) ?? (items.length === 1 && !creating ? items[0] : undefined);
  const [notice, setNotice] = useState('');
  return (
    <>
      <div className="head">
        <h1>{t('dir.title')}</h1>
        <span className="d">{t('dir.subtitle')}</span>
        {p.write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('dir.new')}</button>
          </span>
        )}
      </div>
      {list.isError && <ErrorLine error={list.error} />}
      {notice && <p className="d" role="status">{notice}</p>}
      {creating && <NewDirectory org={p.org} onDone={(id) => { setParams(id ? { d: id } : {}, { replace: true }); }} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('dir.name')}</th>
                <th>{t('dir.flavor')}</th>
                <th>{t('dir.url')}</th>
                <th>{t('dir.schedule')}</th>
                <th>{t('dir.lastSuccess')}</th>
                <th>{t('dir.lastError')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr><td colSpan={7} className="empty">{t('dir.none')}</td></tr>
              )}
              {items.map((d) => (
                <tr key={d.id} className={`row${d.id === selected?.id ? ' sel' : ''}`} aria-selected={d.id === selected?.id} onClick={() => { setParams({ d: d.id }, { replace: true }); }}>
                  <td><StatusLabel status={d.status} /></td>
                  <td>
                    <a className="b" href={`?d=${d.id}`} onClick={(e) => { e.preventDefault(); setParams({ d: d.id }, { replace: true }); }}>{d.name}</a>
                  </td>
                  <td>{d.flavor === 'active_directory' ? 'AD' : 'OpenLDAP'}</td>
                  <td className="d">{d.url}</td>
                  <td><Interval minutes={d.sync_interval_minutes} /></td>
                  <td>{d.last_success_at ? fmt.dateTime(d.last_success_at) : <span className="d">{t('dir.never')}</span>}</td>
                  <td>{d.last_error ? <span className="hi" title={d.last_error}>{splitFailure(d.last_error).code}</span> : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && !creating && <DirectoryView
          key={selected.id}
          dir={selected}
          write={p.write}
          onDeleted={(r) => { setNotice(r.retired ? t('dir.retired', { n: r.users_disabled }) : t('dir.deleted')); }}
        />}
    </>
  );
}
