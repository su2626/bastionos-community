// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type SyntheticEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { NodeTree } from '../components/NodeTree';
import { NodesPanel } from '../components/Nodes';
import { HypervisorImport } from './HypervisorImport';
import { AssetCsvImport } from './AssetCsvImport';
import { exportAssetsCSV } from '../lib/assetCsv';
import { ZoneCombo } from '../components/ZoneCombo';
import { ProtocolPorts } from '../components/ProtocolPorts';
import { SecretFields } from '../components/SecretFields';
import { defaultPorts, portsFor, protocolsOf, type Ports } from '../lib/ports';
import { TagChips } from '../components/Tags';
import { ErrorLine, Loading, MoreMenu, StatusLabel } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useDebounced } from '../lib/debounce';
import { useKeys } from '../lib/keys';
import { nodePaths, normalizeTag, pushCounts, useApplyTemplate, useAssets, useAssetTags, useCreateAsset, useNewAccount, useNodes, usePlatforms, useSummary, useTemplates, type AssetFilter } from '../lib/inventory';
import { credentialTypeOf, noSecret, secretBody, type CredentialType, type SecretInput } from '../lib/secrets';
import { useSession } from '../lib/session';

type View = 'active' | 'disabled' | 'all';

/** The form that creates an asset; protocols default to the platform's. */
function NewAsset({ org, accounts, secrets, onDone }: { org: string; accounts: boolean; secrets: boolean; onDone: (id?: string) => void }) {
  const t = useT();
  const platforms = usePlatforms();
  const nodes = useNodes(org);
  const create = useCreateAsset(org);
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [platform, setPlatform] = useState('linux');
  const [node, setNode] = useState('');
  const [zone, setZone] = useState('');
  const [description, setDescription] = useState('');
  // null until the platforms are known: then the platform's defaults.
  const [edited, setPorts] = useState<Ports | null>(null);
  // The optional first account, created in the same go.
  const newAccount = useNewAccount(org);
  const [accUser, setAccUser] = useState('');
  const [accType, setAccType] = useState<CredentialType>('password');
  const [secret, setSecret] = useState<SecretInput>(noSecret);
  // Set as each step succeeds: a retry resumes after what already exists.
  const [assetMade, setAssetMade] = useState<string | undefined>();
  const [accMade, setAccMade] = useState<string | undefined>();
  // Set once the first account's secret is stored too: until then a retry
  // stores it again on the account already made.
  const [accDone, setAccDone] = useState(false);
  const [accPrivileged, setAccPrivileged] = useState(false);
  // Reusable accounts given to the asset once it exists (ADR-0028), after
  // the first account: a per-asset one can push through it (ADR-0154).
  const templates = useTemplates(org, accounts && org !== '');
  const applyTemplate = useApplyTemplate(org);
  const [picked, setPicked] = useState<string[]>([]);
  const [applied, setApplied] = useState<string[]>([]);
  // Pushes the applied templates could not queue: shown before closing.
  const [notPushed, setNotPushed] = useState<ReturnType<typeof pushCounts> | null>(null);
  const pushFailures = useRef<ReturnType<typeof pushCounts>>({ queued: 0, failed: 0, reasons: [] });
  const activeTemplates = (templates.data?.items ?? []).filter((x) => x.status === 'active');
  const paths = nodePaths(nodes.data?.items ?? []);
  const sortedNodes = [...paths.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const chosen = platforms.data?.items.find((p) => p.id === platform);
  const ports = edited ?? defaultPorts(chosen);
  const protocols = protocolsOf(chosen, ports);

  const withAccount = accounts && accUser.trim() !== '';
  const addTemplates = async (asset: string) => {
    const done = [...applied];
    const seen = pushFailures.current;
    for (const id of picked.filter((x) => !applied.includes(x))) {
      const res = await applyTemplate.mutateAsync({ id, body: { assets: [asset] } });
      done.push(id);
      setApplied([...done]);
      const c = pushCounts(res.items);
      seen.failed += c.failed;
      seen.reasons = [...new Set([...seen.reasons, ...c.reasons])];
    }
    if (seen.failed > 0 && notPushed === null) {
      // The asset and its accounts exist: say which pushes need another go.
      setNotPushed({ ...seen });
      return;
    }
    onDone(asset);
  };
  const addAccount = (asset: string) => {
    if (!withAccount || accDone) {
      void addTemplates(asset).catch(() => undefined);
      return;
    }
    newAccount.mutate(
      {
        asset,
        account: { username: accUser.trim(), credential_type: accType, privileged: accPrivileged },
        secret: secrets ? secretBody(accType, secret) : null,
        existing: accMade,
        made: setAccMade,
      },
      {
        onSuccess: () => {
          setAccDone(true);
          void addTemplates(asset).catch(() => undefined);
        },
      },
    );
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (assetMade) {
      addAccount(assetMade);
      return;
    }
    create.mutate(
      { name: name.trim(), address: address.trim(), platform, protocols, ...(node ? { node_id: node } : {}), ...(zone ? { zone_id: zone } : {}), ...(description.trim() ? { description: description.trim() } : {}) },
      {
        onSuccess: (a) => {
          setAssetMade(a.id);
          addAccount(a.id);
        },
      },
    );
  };

  return (
    <form className="pn" onSubmit={submit} aria-label={t('assets.new')} autoComplete="off">
      <div className="sec">
        <b>{t('assets.new')}</b>
      </div>
      <div className="form">
        <fieldset className="part" disabled={assetMade !== undefined || create.isPending}>
        <label htmlFor="na-name" className="d">
          {t('assets.name')}
        </label>
        <input id="na-name" className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor="na-address" className="d">
          {t('assets.address')}
        </label>
        <input
          id="na-address"
          className="box"
          required
          maxLength={253}
          placeholder="10.0.0.12 · web-01.example.com"
          spellCheck={false}
          value={address}
          onChange={(e) => { setAddress(e.target.value); }}
        />
        <label htmlFor="na-platform" className="d">
          {t('assets.platform')}
        </label>
        <select
          id="na-platform"
          className="box"
          value={platform}
          onChange={(e) => {
            setPlatform(e.target.value);
            const next = platforms.data?.items.find((p) => p.id === e.target.value);
            if (next) setPorts(portsFor(next, ports));
          }}
        >
          {platforms.data?.items.map((p) => (
            <option key={p.id} value={p.id}>
              {p.display_name}
            </option>
          ))}
        </select>
        <span className="d">{t('assets.protocols')}</span>
        <ProtocolPorts platform={chosen} ports={ports} onChange={setPorts} />
        {protocols.length === 0 && <p className="full bad">{t('assets.protocolsNone')}</p>}
        <label htmlFor="na-node" className="d">
          {t('assets.node')}
        </label>
        <select id="na-node" className="box" value={node} onChange={(e) => { setNode(e.target.value); }}>
          <option value="">{t('assets.noNode')}</option>
          {sortedNodes.map(([id, path]) => (
            <option key={id} value={id}>
              {path}
            </option>
          ))}
        </select>
        <label htmlFor="na-zone" className="d">
          {t('zones.zone')}
        </label>
        <ZoneCombo org={org} id="na-zone" label={t('zones.zone')} value={zone} onChange={setZone} />
        <label htmlFor="na-desc" className="d">
          {t('assets.description')}
        </label>
        <input id="na-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        </fieldset>
        {accounts && (
          <fieldset className="part" disabled={accMade !== undefined || create.isPending || newAccount.isPending}>
            <div className="full sec">
              <b>{t('assets.firstAccount')}</b> <span className="f">{t('assets.firstAccountHint')}</span>
            </div>
            <label htmlFor="na-acc" className="d">
              {t('accounts.username')}
            </label>
            <input id="na-acc" className="box" maxLength={128} pattern="\S+" spellCheck={false} placeholder="root" value={accUser} onChange={(e) => { setAccUser(e.target.value); }} />
            {withAccount && (
              <>
                <label htmlFor="na-acc-type" className="d">
                  {t('accounts.type')}
                </label>
                <select id="na-acc-type" className="box" value={accType} onChange={(e) => { setAccType(credentialTypeOf(e.target.value)); }}>
                  <option value="password">{t('accounts.password')}</option>
                  <option value="ssh_key">{t('accounts.sshKey')}</option>
                  <option value="token">{t('accounts.token')}</option>
                </select>
                <span />
                <label className="check">
                  <input type="checkbox" checked={accPrivileged} onChange={(e) => { setAccPrivileged(e.target.checked); }} />
                  {t('accounts.privileged')}
                </label>
              </>
            )}
          </fieldset>
        )}
        {accounts && activeTemplates.length > 0 && (
          <fieldset className="part" disabled={create.isPending || newAccount.isPending || applyTemplate.isPending}>
            <span className="d">{t('assets.templates')}</span>
            <span className="checks">
              {activeTemplates.map((x) => (
                <label key={x.id} className="check">
                  <input
                    type="checkbox"
                    checked={picked.includes(x.id)}
                    disabled={applied.includes(x.id)}
                    onChange={(e) => { setPicked((p) => (e.target.checked ? [...p, x.id] : p.filter((y) => y !== x.id))); }}
                  />
                  {x.name}
                </label>
              ))}
            </span>
          </fieldset>
        )}
        {withAccount && secrets && <SecretFields id="na-sec" type={accType} value={secret} onChange={setSecret} />}
        {create.isError && (
          <div className="full">
            <ErrorLine error={create.error} />
          </div>
        )}
        {applyTemplate.isError && (
          <div className="full">
            <ErrorLine error={applyTemplate.error} />
          </div>
        )}
        {notPushed !== null && (
          <p className="full hi" role="status">
            {t('acct.notPushed', { n: notPushed.failed, reasons: notPushed.reasons.map((r) => t(`acct.push.${r}`)).join(', ') })}
          </p>
        )}
        {newAccount.isError && (
          <div className="full">
            <p className="bad">{accMade !== undefined ? t('accounts.madeNoSecret') : t('assets.madeNoAccount')}</p>
            <ErrorLine error={newAccount.error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={create.isPending || newAccount.isPending || applyTemplate.isPending || protocols.length === 0}>
            {notPushed !== null ? t('common.close') : assetMade !== undefined ? t('common.retry') : t('common.create')} ↵
          </button>
          <button className="btn" type="button" onClick={() => { onDone(assetMade); }}>
            {t('common.cancel')}
          </button>
        </div>
      </div>
    </form>
  );
}

export function AssetsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const navigate = useNavigate();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const canWrite = permissions.has('assets:write') || permissions.has('installation:organizations:write');
  const canWriteAccounts = permissions.has('accounts:write') || permissions.has('installation:organizations:write');
  const canWriteSecrets = permissions.has('secrets:write') || permissions.has('installation:organizations:write');
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState('');
  const [view, setView] = useState<View>('active');
  const [platform, setPlatform] = useState('');
  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const [sel, setSel] = useState(0);
  const filterRef = useRef<HTMLInputElement>(null);
  const creating = params.get('new') === '1' && canWrite;
  const editingNodes = params.get('nodes') === '1' && canWrite;
  const importing = params.get('import') === '1' && canWrite;
  const importingCsv = params.get('csv') === '1' && canWrite;
  const [exportError, setExportError] = useState<unknown>(null);
  const [exporting, setExporting] = useState(false);
  // « tag:k=v » in the search field is a tag filter, added on Enter, never a name search.
  const typed = q.trim();
  const debounced = useDebounced(typed.toLowerCase().startsWith('tag:') ? '' : typed, 250);
  // The folder and the tags are in the address, so a link can carry them.
  const node = params.get('node') ?? '';
  const tags = params.getAll('tag');
  const zone = params.get('zone') ?? '';
  // Pages belong to one filter: a new filter starts again from the first page.
  const filterKey = JSON.stringify([orgId, debounced, view, platform, node, tags, zone]);
  const cursors = pager.key === filterKey ? pager.cursors : [];
  const setCursors = (fn: (c: string[]) => string[]) => {
    setPager({ key: filterKey, cursors: fn(cursors) });
    setSel(0);
  };

  const filter: AssetFilter = {
    ...(debounced ? { q: debounced } : {}),
    ...(view !== 'all' ? { status: view } : {}),
    ...(platform ? { platform } : {}),
    ...(node ? { node_id: node } : {}),
    ...(tags.length ? { tags } : {}),
    ...(zone ? { zone_id: zone } : {}),
    ...(cursors.length ? { cursor: cursors[cursors.length - 1] ?? '' } : {}),
  };
  const assets = useAssets(orgId, filter);
  const summary = useSummary(orgId);
  const platforms = usePlatforms();
  const nodes = useNodes(orgId);
  const tagList = useAssetTags(orgId, orgId !== '');
  const paths = nodePaths(nodes.data?.items ?? []);
  const items = assets.data?.items ?? [];
  const selected = Math.min(sel, Math.max(items.length - 1, 0));
  const next = assets.data?.next_cursor;
  const s = summary.data;

  const setFlag = (flag: 'new' | 'nodes' | 'import' | 'csv', on: boolean) => {
    const p = new URLSearchParams(params);
    if (on) p.set(flag, '1');
    else p.delete(flag);
    setParams(p, { replace: true });
  };
  const setCreating = (on: boolean) => { setFlag('new', on); };
  const setNode = (id: string) => {
    const p = new URLSearchParams(params);
    if (id) p.set('node', id);
    else p.delete('node');
    setParams(p, { replace: true });
  };
  const setZone = (id: string) => {
    const p = new URLSearchParams(params);
    if (id) p.set('zone', id);
    else p.delete('zone');
    setParams(p, { replace: true });
  };
  const setTags = (next: string[]) => {
    const p = new URLSearchParams(params);
    p.delete('tag');
    for (const tag of next) p.append('tag', tag);
    setParams(p, { replace: true });
  };

  useKeys({
    '/': () => filterRef.current?.focus(),
    j: () => { setSel(Math.min(selected + 1, items.length - 1)); },
    k: () => { setSel(Math.max(selected - 1, 0)); },
    Enter: () => {
      const a = items[selected];
      if (a) void navigate(a.id);
    },
    ']': () => {
      if (next) setCursors((c) => [...c, next]);
    },
    '[': () => { setCursors((c) => c.slice(0, -1)); },
    ...(canWrite ? { n: () => { setCreating(true); } } : {}),
  });

  // The export takes every asset the filter keeps, not the page shown (exportAssetsCSV drops the cursor).
  const doExport = () => {
    setExporting(true);
    setExportError(null);
    exportAssetsCSV(orgId, filter)
      .catch(setExportError)
      .finally(() => { setExporting(false); });
  };

  const views: { id: View; label: string; n?: number }[] = [
    { id: 'active', label: t('assets.viewActive'), ...(s ? { n: s.assets_active } : {}) },
    { id: 'disabled', label: t('assets.viewDisabled'), ...(s ? { n: s.assets_disabled } : {}) },
    { id: 'all', label: t('assets.viewAll') },
  ];

  return (
    <>
      <div className="head">
        <h1>{t('assets.title')}</h1>
        <span className="d">{t('assets.subtitle')}</span>
        <span className="r actions">
          <MoreMenu
            items={[
              { label: t('assets.exportCsv'), onClick: doExport, disabled: exporting || orgId === '' },
              ...(canWrite
                ? [
                    { label: t('nodes.manage'), onClick: () => { setFlag('nodes', !editingNodes); }, pressed: editingNodes },
                    { label: t('assets.importCsv'), onClick: () => { setFlag('csv', !importingCsv); }, pressed: importingCsv },
                    { label: t('assets.importHv'), onClick: () => { setFlag('import', !importing); }, pressed: importing },
                  ]
                : []),
            ]}
          />
          {canWrite && (
            <button className="btn pri" type="button" onClick={() => { setCreating(true); }}>
              + {t('assets.new')}
            </button>
          )}
        </span>
      </div>
      {exportError !== null && <ErrorLine error={exportError} />}
      {editingNodes && <NodesPanel org={orgId} onClose={() => { setFlag('nodes', false); }} />}
      {importingCsv && <AssetCsvImport org={orgId} onClose={() => { setFlag('csv', false); }} />}
      {importing && <HypervisorImport org={orgId} onClose={() => { setFlag('import', false); }} />}
      {creating && (
        <NewAsset
          org={orgId}
          accounts={canWriteAccounts}
          secrets={canWriteSecrets}
          onDone={(id) => {
            setCreating(false);
            if (id) void navigate(id);
          }}
        />
      )}
      <div className="acct-split">
      <NodeTree org={orgId} value={node} onChange={setNode} />
      <div className="acct-main">
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          ref={filterRef}
          value={q}
          onChange={(e) => { setQ(e.target.value); }}
          list="assets-search-tags"
          onKeyDown={(e) => {
            if (e.key === 'Escape') e.currentTarget.blur();
            if (e.key === 'Enter' && typed.toLowerCase().startsWith('tag:')) {
              e.preventDefault();
              const tag = normalizeTag(typed.slice(4));
              if (tag) {
                if (!tags.includes(tag)) setTags([...tags, tag]);
                setQ('');
              }
            }
          }}
          placeholder={t('assets.filter')}
          aria-label={t('assets.filterLabel')}
          maxLength={200}
        />
        <span className="tabs" role="group" aria-label={t('assets.view')}>
          {views.map((v) => (
            <button key={v.id} type="button" className={`tab${v.id === view ? ' on' : ''}`} aria-pressed={v.id === view} onClick={() => { setView(v.id); }}>
              {v.label}
              {v.n !== undefined && ` ${String(v.n)}`}
            </button>
          ))}
        </span>
        <label>
          <span className="sr-only">{t('assets.platform')}</span>
          <select className="box" value={platform} onChange={(e) => { setPlatform(e.target.value); }}>
            <option value="">{t('assets.allPlatforms')}</option>
            {platforms.data?.items.map((p) => (
              <option key={p.id} value={p.id}>
                {p.display_name}
              </option>
            ))}
          </select>
        </label>
        <datalist id="assets-search-tags">
          {(tagList.data?.items ?? []).filter((c) => !tags.includes(c.tag)).map((c) => <option key={c.tag} value={`tag:${c.tag}`} />)}
        </datalist>
        <TagChips tags={tags} onRemove={(tag) => { setTags(tags.filter((x) => x !== tag)); }} />
        <ZoneCombo org={orgId} id="assets-zone" label={t('zones.filterAssets')} value={zone} onChange={setZone} />
      </div>
      {assets.isError && <ErrorLine error={assets.error} />}
      {assets.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('assets.name')}</th>
                <th>{t('assets.address')}</th>
                <th>{t('assets.platform')}</th>
                <th>{t('assets.protocols')}</th>
                <th>{t('assets.node')}</th>
                <th>{t('tags.title')}</th>
                <th className="num">{t('assets.updated')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">
                    {debounced || platform || node || zone || tags.length > 0 || view !== 'active' ? t('assets.noMatch') : t('dash.empty')}
                  </td>
                </tr>
              )}
              {items.map((a, i) => (
                <tr
                  key={a.id}
                  className={`row${i === selected ? ' sel' : ''}`}
                  onClick={() => void navigate(a.id)}
                  aria-selected={i === selected}
                >
                  <td>
                    <StatusLabel status={a.status} />
                  </td>
                  <td>
                    <a
                      className="b"
                      href={a.id}
                      onClick={(e) => {
                        e.preventDefault();
                        void navigate(a.id);
                      }}
                    >
                      {a.name}
                    </a>
                  </td>
                  <td className="d">{a.address}</td>
                  <td>{platforms.data?.items.find((p) => p.id === a.platform)?.display_name ?? a.platform}</td>
                  <td>{a.protocols.map((p) => `${p.name}:${String(p.port)}`).join(' ')}</td>
                  <td className="tag">{a.node_id ? paths.get(a.node_id) ?? '' : ''}</td>
                  <td>
                    <TagChips tags={a.tags} onPick={(tag) => { if (!tags.includes(tag)) setTags([...tags, tag]); }} />
                  </td>
                  <td className="num d">{fmt.dateTime(a.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      </div>
      </div>
      <div className="keys">
        <span>
          <kbd>/</kbd>
          {t('keys.filter')}
        </span>
        <span>
          <kbd>j k</kbd>
          {t('keys.move')}
        </span>
        <span>
          <kbd>↵</kbd>
          {t('keys.open')}
        </span>
        {canWrite && (
          <span>
            <kbd>n</kbd>
            {t('assets.new')}
          </span>
        )}
        <span className="r">
          {t('keys.page', { n: cursors.length + 1 })}
          <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>
            [ {t('keys.prev')}
          </button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>
            {t('keys.next')} ]
          </button>
        </span>
      </div>
    </>
  );
}
