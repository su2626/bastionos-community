// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useRef, useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import { TagChips, TagInput } from '../components/Tags';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { ZoneCombo } from '../components/ZoneCombo';
import { useDebounced } from '../lib/debounce';
import {
  ITEM_STATES,
  KINDS_WITH_USER,
  NO_ID,
  SOURCE_KINDS,
  URL_EXAMPLE,
  useDiscovery,
  useDiscoveryActions,
  useItems,
  useSources,
  useSyncs,
  type DiscoveryItem,
  type DiscoveryItemState,
  type DiscoverySource,
  type DiscoverySourceInput,
  type DiscoverySourceKind,
  type DiscoverySync,
} from '../lib/discovery';
import { useDateFormat, useT } from '../lib/i18n';
import { nodePaths, useNodes } from '../lib/inventory';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { DiscoveryAccounts } from './DiscoveryAccounts';

const clamp = (v: string, lo: number, hi: number, def: number) => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) && n >= lo && n <= hi ? n : def;
};

function SourceEditor({ org, source, onDone }: { org: string; source: DiscoverySource | undefined; onDone: () => void }) {
  const t = useT();
  const { save } = useDiscoveryActions(org);
  const nodes = useNodes(org);
  const paths = [...nodePaths(nodes.data?.items ?? []).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const [name, setName] = useState(source?.name ?? '');
  const [kind, setKind] = useState<DiscoverySourceKind>(source?.kind ?? 'netbox');
  const [url, setUrl] = useState(source?.url ?? '');
  const [username, setUsername] = useState(source?.username ?? '');
  const [credential, setCredential] = useState('');
  const [ca, setCa] = useState(source?.ca_pem ?? '');
  const [active, setActive] = useState((source?.status ?? 'active') === 'active');
  const [node, setNode] = useState(source?.node_id ?? '');
  const [zone, setZone] = useState(source?.zone_id ?? '');
  const [prefix, setPrefix] = useState(source?.name_prefix ?? '');
  const [tags, setTags] = useState<string[]>(source?.tags ?? []);
  const [auto, setAuto] = useState(source?.auto_import ?? false);
  const [interval, setInterval] = useState(String(source?.interval_minutes ?? 0));
  const [ranges, setRanges] = useState((source?.ranges ?? []).join('\n'));
  const [ports, setPorts] = useState((source?.ports ?? []).join(', '));
  const network = kind === 'network';
  // The stored credential goes only where it went: a new kind, URL or
  // user needs it again (the module refuses otherwise).
  const moved = source !== undefined && (kind !== source.kind || url.trim().replace(/\/+$/, '') !== source.url || username !== source.username);
  const needCredential = !network && (source === undefined || moved);

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const minutes = clamp(interval, 0, 10080, 0);
    const body: DiscoverySourceInput = {
      name: name.trim(),
      kind,
      url: network ? '' : url.trim(),
      ca_pem: network ? '' : ca,
      username: KINDS_WITH_USER.includes(kind) ? username.trim() : '',
      credential: network ? '' : credential,
      ...(network
        ? {
            ranges: ranges.split(/[\s,;]+/).filter((x) => x !== ''),
            ports: ports.split(/[\s,;]+/).filter((x) => x !== '').map(Number),
          }
        : {}),
      status: active ? 'active' : 'disabled',
      node_id: node || NO_ID,
      zone_id: zone || NO_ID,
      name_prefix: prefix,
      tags,
      auto_import: auto,
      interval_minutes: minutes > 0 && minutes < 15 ? 15 : minutes,
    };
    save.mutate({ ...(source ? { id: source.id } : {}), body }, { onSuccess: onDone });
  };
  const title = source ? t('disc.editTitle', { name: source.name }) : t('disc.new');
  const hint: Record<DiscoverySourceKind, Key> = {
    netbox: 'disc.hint.netbox', proxmox: 'disc.hint.proxmox', vcenter: 'disc.hint.vcenter',
    aws: 'disc.hint.aws', azure: 'disc.hint.azure', gcp: 'disc.hint.gcp', network: 'disc.hint.network',
  };
  const userLabel: Partial<Record<DiscoverySourceKind, Key>> = { vcenter: 'disc.username', aws: 'disc.accessKeyId', azure: 'disc.azureApp' };
  const secretLabel: Record<DiscoverySourceKind, Key> = {
    netbox: 'disc.token', proxmox: 'disc.token', vcenter: 'disc.password',
    aws: 'disc.secretKey', azure: 'disc.clientSecret', gcp: 'disc.serviceKey', network: 'disc.token',
  };
  const [keyFile, setKeyFile] = useState('');
  // Only the latest read counts: a file chosen before another one, or
  // before the kind changed, never fills the credential.
  const reads = useRef(0);
  const readKey = (file: File | undefined) => {
    const read = ++reads.current;
    setKeyFile('');
    setCredential('');
    if (!file) return;
    void file.text().then((text) => {
      if (read !== reads.current) return;
      try {
        const k = JSON.parse(text) as { type?: unknown; client_email?: unknown };
        if (k.type === 'service_account' && typeof k.client_email === 'string') {
          setCredential(text);
          setKeyFile(k.client_email);
          return;
        }
      } catch {
        // not JSON
      }
      setKeyFile('!');
    });
  };

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
      </div>
      <label htmlFor="ds-name" className="d">
        {t('disc.name')}
      </label>
      <input id="ds-name" className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="ds-kind" className="d">
        {t('disc.kind')}
      </label>
      <select id="ds-kind" className="box" value={kind} onChange={(e) => { reads.current++; setKind(e.target.value as DiscoverySourceKind); setCredential(''); setKeyFile(''); }}>
        {SOURCE_KINDS.map((k) => (
          <option key={k} value={k}>
            {t(`disc.kind.${k}` as Key)}
          </option>
        ))}
      </select>
      {network ? (
        <>
          <label htmlFor="ds-ranges" className="d">
            {t('disc.ranges')}
          </label>
          <textarea id="ds-ranges" className="box" rows={3} required spellCheck={false} placeholder="10.0.0.0/24&#10;10.0.1.10-50" value={ranges} onChange={(e) => { setRanges(e.target.value); }} />
          <label htmlFor="ds-ports" className="d">
            {t('disc.ports')}
          </label>
          <input id="ds-ports" className="box" spellCheck={false} placeholder="22, 3389, 5432" value={ports} onChange={(e) => { setPorts(e.target.value); }} />
        </>
      ) : (
        <>
          <label htmlFor="ds-url" className="d">
            {t('disc.url')}
          </label>
          <input id="ds-url" className="box" required type="url" maxLength={500} placeholder={URL_EXAMPLE[kind]} value={url} onChange={(e) => { setUrl(e.target.value); }} />
        </>
      )}
      {KINDS_WITH_USER.includes(kind) && (
        <>
          <label htmlFor="ds-user" className="d">
            {t(userLabel[kind] ?? 'disc.username')}
          </label>
          <input id="ds-user" className="box" required maxLength={256} autoComplete="off" spellCheck={false} value={username}
            placeholder={kind === 'azure' ? 'contoso.onmicrosoft.com/00000000-…' : ''} onChange={(e) => { setUsername(e.target.value); }} />
        </>
      )}
      {!network && (
      <label htmlFor="ds-cred" className="d">
        {t(secretLabel[kind])}
      </label>
      )}
      {network ? null : kind === 'gcp' ? (
        <span>
          <input id="ds-cred" type="file" accept="application/json,.json" onChange={(e) => { readKey(e.target.files?.[0]); }} />
          {keyFile !== '' && keyFile !== '!' && <span className="f"> {t('disc.keyLoaded', { account: keyFile })}</span>}
          {keyFile === '!' && <span className="callout bad" role="alert"> {t('disc.keyInvalid')}</span>}
          {!needCredential && keyFile === '' && <span className="f"> {t('disc.credentialKept')}</span>}
        </span>
      ) : (
        <input
          id="ds-cred"
          className="box"
          type="password"
          autoComplete="new-password"
          maxLength={4096}
          required={needCredential}
          placeholder={needCredential ? '' : t('disc.credentialKept')}
          value={credential}
          onChange={(e) => { setCredential(e.target.value); }}
        />
      )}
      <p className="full f">{t(hint[kind])}</p>
      {moved && credential === '' && (
        <p className="full callout bad" role="alert">
          {t('disc.credentialAgain')}
        </p>
      )}
      {!network && (
        <>
          <label htmlFor="ds-ca" className="d">
            {t('disc.ca')}
          </label>
          <textarea id="ds-ca" className="box" rows={3} maxLength={32768} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={ca} onChange={(e) => { setCa(e.target.value); }} />
        </>
      )}
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('disc.active')}
      </label>

      <div className="full sec">
        <b>{t('disc.assets')}</b>
      </div>
      <label htmlFor="ds-node" className="d">
        {t('assets.node')}
      </label>
      <select id="ds-node" className="box" value={node} onChange={(e) => { setNode(e.target.value); }}>
        <option value="">{t('assets.noNode')}</option>
        {paths.map(([id, path]) => (
          <option key={id} value={id}>
            {path}
          </option>
        ))}
      </select>
      <label htmlFor="ds-zone" className="d">
        {t('zones.zone')}
      </label>
      <ZoneCombo org={org} id="ds-zone" label={t('zones.zone')} value={zone} onChange={setZone} />
      <label htmlFor="ds-prefix" className="d">
        {t('disc.prefix')}
      </label>
      <input id="ds-prefix" className="box" maxLength={64} value={prefix} onChange={(e) => { setPrefix(e.target.value); }} />
      <span className="d">{t('disc.tags')}</span>
      <span>
        <TagChips tags={tags} onRemove={(x) => { setTags((v) => v.filter((y) => y !== x)); }} />
        <TagInput label={t('disc.tags')} suggestions={[]} onAdd={(x) => { setTags((v) => (v.includes(x) || v.length >= 20 ? v : [...v, x])); }} />
      </span>

      <div className="full sec">
        <b>{t('disc.when')}</b>
      </div>
      <label htmlFor="ds-interval" className="d">
        {t('disc.interval')}
      </label>
      <span>
        <input id="ds-interval" className="box hm" type="number" min={0} max={10080} value={interval} onChange={(e) => { setInterval(e.target.value); }} />{' '}
        <span className="f">{t('disc.intervalNote')}</span>
      </span>
      <span />
      <label className="check">
        <input type="checkbox" checked={auto} onChange={(e) => { setAuto(e.target.checked); }} />
        {t('disc.auto')}
      </label>
      <p className="full f">{t('disc.ownerNote')}</p>

      {save.isError && (
        <div className="full">
          <ErrorLine error={save.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={save.isPending || (needCredential && credential === '')}>
          {source ? t('common.save') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function SyncStatus({ sync }: { sync: Pick<DiscoverySync, 'status'> & { error?: string } }) {
  const t = useT();
  const tone = sync.status === 'succeeded' ? (sync.error ? 'st-amb' : 'st-go') : sync.status === 'failed' ? 'st-red' : 'st-off';
  return <span className={`st ${tone}`}>{t(`disc.sync.${sync.status}` as Key)}</span>;
}

// The codes a sync or an import reports, shown in words.
const ERROR_CODES = new Set([
  'SOURCE_UNREACHABLE',
  'SOURCE_TLS_FAILED',
  'SOURCE_UNAUTHORIZED',
  'SOURCE_BAD_RESPONSE',
  'SOURCE_TOO_MANY_ITEMS',
  'SOURCE_ADDRESS_FORBIDDEN',
  'SOURCE_DELETED',
  'CREDENTIAL_UNREADABLE',
  'INTERRUPTED',
  'IMPORT_USER_NOT_ALLOWED',
  'IMPORT_MODULE_NOT_ENTITLED',
  'IMPORT_FAILED',
  'NAME_TAKEN',
  'INVALID_ASSET',
  'NOT_FOUND',
  'NO_ADDRESS',
  'ITEM_IGNORED',
]);

/** A sync's or an item's error in words, with its code. */
function useErrorText() {
  const t = useT();
  return (code: string | undefined) => {
    if (!code) return '';
    return ERROR_CODES.has(code) ? `${t(`disc.err.${code}` as Key)} (${code})` : code;
  };
}

function SyncsTable({ query, showSource }: { query: ReturnType<typeof useSyncs>; showSource: boolean }) {
  const syncs: readonly DiscoverySync[] = query.data?.pages.flatMap((p) => p.items) ?? [];
  const t = useT();
  const fmt = useDateFormat();
  const errorText = useErrorText();
  return (
    <>
      <table>
      <thead>
        <tr>
          <th>{t('disc.syncAt')}</th>
          <th>{t('disc.state')}</th>
          {showSource && <th>{t('disc.source')}</th>}
          <th>{t('disc.counts')}</th>
          <th>{t('disc.error')}</th>
        </tr>
      </thead>
      <tbody>
        {syncs.length === 0 && (
          <tr>
            <td colSpan={showSource ? 5 : 4} className="empty">
              {t('disc.noSyncs')}
            </td>
          </tr>
        )}
        {syncs.map((y) => (
          <tr key={y.id}>
            <td className="d">
              {fmt.stamp(y.started_at)} · {t(y.trigger === 'manual' ? 'disc.manual' : 'disc.scheduled')}
            </td>
            <td>
              <SyncStatus sync={y} />
            </td>
            {showSource && <td>{y.source_name}</td>}
            <td className="d">{t('disc.syncCounts', { found: y.found, added: y.added, changed: y.changed, missing: y.missing, imported: y.imported })}</td>
            <td className="d">{errorText(y.error)}</td>
          </tr>
        ))}
      </tbody>
      </table>
      {query.hasNextPage && (
        <p className="pad">
          <button type="button" className="btn" disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
            {t('areq.more')}
          </button>
        </p>
      )}
    </>
  );
}

/** A source: its state, reading it now, importing all it found. */
function SourceDetail({ org, source: s, editable, deletable, onEdit, onClose }: { org: string; source: DiscoverySource; editable: boolean; deletable: boolean; onEdit: () => void; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const errorText = useErrorText();
  const { sync, remove, importItems } = useDiscoveryActions(org);
  const syncs = useSyncs(org, s.id);
  const [confirming, setConfirming] = useState(false);
  const running = s.last_sync?.status === 'running';
  const pending = s.items.new + s.items.changed;
  return (
    <section aria-label={s.name} className="form">
      <div className="full sec">
        <b>{s.name}</b> <StatusLabel status={s.status} /> <span className="tag">{t(`disc.kind.${s.kind}` as Key)}</span>
      </div>
      <span className="d">{s.kind === 'network' ? t('disc.ranges') : t('disc.url')}</span>
      <span className="d">{s.kind === 'network' ? (s.ranges ?? []).join(', ') : s.url}</span>
      <span className="d">{t('disc.owner')}</span>
      <span>{s.owner.name}</span>
      <span className="d">{t('disc.lastSync')}</span>
      <span>
        {s.last_sync ? (
          <>
            <SyncStatus sync={s.last_sync} /> {s.last_sync.ended_at ? fmt.stamp(s.last_sync.ended_at) : ''} {errorText(s.last_sync.error)}
          </>
        ) : (
          t('disc.neverSynced')
        )}
      </span>
      <span className="d">{t('disc.items')}</span>
      <span>{t('disc.itemCounts', { ...s.items })}</span>
      {importItems.isSuccess && <p className="full callout">{t('disc.imported', { ...importItems.data })}</p>}
      {[sync, remove, importItems].map((m, i) =>
        m.isError ? (
          <div key={i} className="full">
            <ErrorLine error={m.error} />
          </div>
        ) : null,
      )}
      <div className="full actions">
        {editable && (
          <>
            <button className="btn pri" type="button" disabled={sync.isPending || running || s.status !== 'active'} onClick={() => { sync.mutate(s.id); }}>
              {running ? t('disc.syncing') : t('disc.syncNow')}
            </button>
            <button className="btn" type="button" disabled={importItems.isPending || pending === 0} onClick={() => { importItems.mutate({ source: s.id }); }}>
              {importItems.isPending ? t('disc.importing') : t('disc.importAll', { n: pending })}
            </button>
            <button className="btn" type="button" onClick={onEdit}>
              {t('common.edit')}
            </button>
          </>
        )}
        <button className="btn" type="button" onClick={onClose}>
          {t('common.close')}
        </button>
        {/* Deleting stays open once the license ends: it removes the credential. */}
        {deletable && (
          <button
            className="btn kill"
            type="button"
            disabled={remove.isPending}
            onClick={() => {
              if (!confirming) {
                setConfirming(true);
                return;
              }
              remove.mutate(s.id, { onSuccess: onClose });
            }}
          >
            {confirming ? t('disc.deleteConfirm') : t('common.delete')}
          </button>
        )}
      </div>
      {confirming && <p className="full f">{t('disc.deleteNote')}</p>}
      <div className="full sec">
        <b>{t('disc.syncs')}</b>
      </div>
      <div className="full wrap">
        {syncs.isError && <ErrorLine error={syncs.error} />}
        <SyncsTable query={syncs} showSource={false} />
      </div>
    </section>
  );
}

function ItemState({ item }: { item: DiscoveryItem }) {
  const t = useT();
  if (item.missing) return <span className="st st-amb">{t('disc.state.missing')}</span>;
  if (item.changed) return <span className="st st-amb">{t('disc.state.changed')}</span>;
  const tone = item.status === 'imported' ? 'st-go' : 'st-off';
  return <span className={`st ${tone}`}>{t(`disc.state.${item.status}` as Key)}</span>;
}

/** What the sources found: filtered on the server, selected, imported or ignored in bulk. */
function Items({ org, sources, editable }: { org: string; sources: readonly DiscoverySource[]; editable: boolean }) {
  const t = useT();
  const errorText = useErrorText();
  const [source, setSource] = useState('');
  const [state, setState] = useState<DiscoveryItemState | ''>('new');
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const items = useItems(org, { source, state, q });
  const list = useMemo(() => items.data?.pages.flatMap((p) => p.items) ?? [], [items.data]);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const { importItems, ignore } = useDiscoveryActions(org);
  const visible = list.filter((i) => selected.has(i.id)).map((i) => i.id);
  const allChecked = list.length > 0 && visible.length === list.length;
  const toggle = (id: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  };
  const done = { onSuccess: () => { setSelected(new Set()); } };
  const filter = (f: () => void) => {
    f();
    setSelected(new Set());
  };
  return (
    <>
      <div className="head">
        <h2>{t('disc.found')}</h2>
        <span className="r actions">
          <label htmlFor="di-source" className="d">
            {t('disc.source')}
          </label>
          <select id="di-source" className="box" value={source} onChange={(e) => { filter(() => { setSource(e.target.value); }); }}>
            <option value="">{t('disc.allSources')}</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
          <label htmlFor="di-state" className="d">
            {t('disc.state')}
          </label>
          <select id="di-state" className="box" value={state} onChange={(e) => { filter(() => { setState(e.target.value as DiscoveryItemState | ''); }); }}>
            <option value="">{t('disc.allStates')}</option>
            {ITEM_STATES.map((s) => (
              <option key={s} value={s}>
                {t(`disc.state.${s}` as Key)}
              </option>
            ))}
          </select>
          <input className="box" type="search" aria-label={t('disc.search')} placeholder={t('disc.search')} maxLength={200} value={text} onChange={(e) => { filter(() => { setText(e.target.value); }); }} />
        </span>
      </div>
      {editable && visible.length > 0 && (
        <div className="pad actions">
          <span className="d">{t('disc.selected', { n: visible.length })}</span>
          <button className="btn pri" type="button" disabled={importItems.isPending} onClick={() => { importItems.mutate({ ids: visible }, done); }}>
            {importItems.isPending ? t('disc.importing') : t('disc.importSelected')}
          </button>
          <button className="btn" type="button" disabled={ignore.isPending} onClick={() => { ignore.mutate({ ids: visible, ignored: true }, done); }}>
            {t('disc.ignore')}
          </button>
          <button className="btn" type="button" disabled={ignore.isPending} onClick={() => { ignore.mutate({ ids: visible, ignored: false }, done); }}>
            {t('disc.unignore')}
          </button>
        </div>
      )}
      {importItems.isSuccess && <p className="pad callout">{t('disc.imported', { ...importItems.data })}</p>}
      {importItems.isError && <ErrorLine error={importItems.error} />}
      {ignore.isError && <ErrorLine error={ignore.error} />}
      {items.isError && <ErrorLine error={items.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              {editable && (
                <th>
                  <input
                    type="checkbox"
                    aria-label={t('disc.selectAll')}
                    checked={allChecked}
                    onChange={() => { setSelected(allChecked ? new Set() : new Set(list.map((i) => i.id))); }}
                  />
                </th>
              )}
              <th>{t('disc.state')}</th>
              <th>{t('disc.name')}</th>
              <th>{t('disc.address')}</th>
              <th>{t('disc.platform')}</th>
              <th>{t('disc.source')}</th>
              <th>{t('disc.asset')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={editable ? 7 : 6} className="empty">
                  {items.isPending ? t('common.loading') : t('disc.noItems')}
                </td>
              </tr>
            )}
            {list.map((i) => (
              <tr key={i.id} className={selected.has(i.id) ? 'sel' : undefined}>
                {editable && (
                  <td>
                    <input type="checkbox" aria-label={t('disc.select', { name: i.name })} checked={selected.has(i.id)} onChange={() => { toggle(i.id); }} />
                  </td>
                )}
                <td>
                  <ItemState item={i} />
                </td>
                <td>
                  {i.name}
                  {i.description && <div className="f">{i.description}</div>}
                </td>
                <td className="d">{i.address || <span className="f">{t('disc.noAddress')}</span>}</td>
                <td className="d">
                  {i.platform}
                  {i.ports && i.ports.length > 0 && <div className="f">{i.ports.join(', ')}</div>}
                </td>
                <td className="d">{i.source_name}</td>
                <td className="d">
                  {i.asset ? (
                    <Link to={`/admin/assets/${i.asset.id}`}>
                      {i.asset.name}
                      {i.asset.status !== 'active' ? ` (${i.asset.status})` : ''}
                    </Link>
                  ) : (
                    <span className={i.error ? 'bad' : undefined}>{errorText(i.error)}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {items.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={items.isFetchingNextPage} onClick={() => void items.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

/** Infrastructure discovery (premium): the sources, what they found, the syncs. */
export function DiscoveryPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useDiscovery();
  const entitled = module?.entitled ?? false;
  const writer = permissions.has('assets:write');
  const editable = writer && entitled;
  const sources = useSources(orgId, module !== undefined);
  const items = useMemo(() => sources.data?.pages.flatMap((p) => p.items) ?? [], [sources.data]);
  const syncs = useSyncs(orgId, '', module !== undefined);
  // What is open belongs to the organization it was opened in.
  const [opened, setOpened] = useState<{ org: string; id: string; edit: boolean } | null>(null);
  const current = opened?.org === orgId ? opened : null;
  const open = (id: string, edit: boolean) => { setOpened({ org: orgId, id, edit }); };
  const selected = current && current.id !== 'new' ? items.find((s) => s.id === current.id) : undefined;
  const accountsReader = permissions.has('accounts:read') || permissions.has('accounts:write');
  const [tab, setTab] = useState<'machines' | 'accounts'>('machines');

  if (!module) {
    return (
      <>
        <div className="head">
          <h1>{t('disc.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{t('disc.notAvailable')}</p>
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head">
        <h1>{t('disc.title')}</h1>
        <span className="d">{t('disc.subtitle')}</span>
        {editable && current === null && tab === 'machines' && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { open('new', true); }}>
              + {t('disc.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{entitled ? t('disc.rule') : t('disc.readOnly')}</p>
        {accountsReader && (
          <div className="seg-tabs" role="tablist" aria-label={t('disc.title')}>
            <button type="button" role="tab" className="seg" aria-selected={tab === 'machines'} onClick={() => { setTab('machines'); }}>
              {t('disc.tab.machines')}
            </button>
            <button type="button" role="tab" className="seg" aria-selected={tab === 'accounts'} onClick={() => { setTab('accounts'); }}>
              {t('disc.tab.accounts')}
            </button>
          </div>
        )}
      </div>
      {accountsReader && tab === 'accounts' ? (
        <DiscoveryAccounts org={orgId} entitled={entitled} writer={permissions.has('accounts:write')} />
      ) : (
      <>
      {editable && current?.edit && (current.id === 'new' || selected) && (
        <div className="pn">
          <SourceEditor key={`${orgId}:${current.id}`} org={orgId} source={selected} onDone={() => { setOpened(null); }} />
        </div>
      )}
      {selected && !(editable && current?.edit) && (
        <div className="pn">
          <SourceDetail
            key={selected.id}
            org={orgId}
            source={selected}
            editable={editable}
            deletable={writer}
            onEdit={() => { open(selected.id, true); }}
            onClose={() => { setOpened(null); }}
          />
        </div>
      )}
      {sources.isError && <ErrorLine error={sources.error} />}
      {sources.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('disc.name')}</th>
                <th>{t('disc.kind')}</th>
                <th>{t('disc.lastSync')}</th>
                <th>{t('disc.items')}</th>
                <th>{t('disc.when')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t('disc.none')}
                  </td>
                </tr>
              )}
              {items.map((s) => (
                <tr key={s.id} className={`row${current?.id === s.id ? ' sel' : ''}`} onClick={() => { open(s.id, false); }}>
                  <td>
                    <StatusLabel status={s.status} />
                  </td>
                  <td>
                    <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); open(s.id, false); }}>
                      {s.name}
                    </button>
                    <div className="f">{s.kind === 'network' ? (s.ranges ?? []).join(', ') : s.url}</div>
                  </td>
                  <td>{t(`disc.kind.${s.kind}` as Key)}</td>
                  <td className="d">
                    {s.last_sync ? (
                      <>
                        <SyncStatus sync={s.last_sync} /> {s.last_sync.ended_at ? fmt.stamp(s.last_sync.ended_at) : ''}
                      </>
                    ) : (
                      t('disc.neverSynced')
                    )}
                  </td>
                  <td className="d">{t('disc.itemCounts', { ...s.items })}</td>
                  <td className="d">
                    {s.interval_minutes > 0 ? t('disc.every', { n: s.interval_minutes }) : t('disc.onDemand')}
                    {s.auto_import ? ` · ${t('disc.autoShort')}` : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {sources.hasNextPage && (
            <p className="pad">
              <button type="button" className="btn" disabled={sources.isFetchingNextPage} onClick={() => void sources.fetchNextPage()}>
                {t('areq.more')}
              </button>
            </p>
          )}
        </div>
      )}
      <Items org={orgId} sources={items} editable={editable} />
      <div className="head">
        <h2>{t('disc.syncs')}</h2>
      </div>
      <div className="wrap">
        {syncs.isError && <ErrorLine error={syncs.error} />}
        <SyncsTable query={syncs} showSource />
      </div>
      </>
      )}
    </>
  );
}
