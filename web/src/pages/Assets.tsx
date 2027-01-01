// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type DragEvent, type SyntheticEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { AssetIcon } from '../components/AssetIcon';
import { Icon, IconBtn } from '../components/Icon';
import type { IconId } from '../components/icons';
import { Pop } from '../components/Pop';
import { FolderPick, Folders, UNFILED, type Dragged } from '../components/Folders';
import { HypervisorImport } from './HypervisorImport';
import { AssetCsvImport } from './AssetCsvImport';
import { exportAssetsCSV } from '../lib/assetCsv';
import { ZoneCombo } from '../components/ZoneCombo';
import { ProtocolPorts } from '../components/ProtocolPorts';
import { SecretFields } from '../components/SecretFields';
import { defaultPorts, portsFor, protocolsOf, type Ports } from '../lib/ports';
import { TagChips } from '../components/Tags';
import { ErrorLine, Loading, Pager, StateDot } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useDebounced } from '../lib/debounce';
import { useKeys } from '../lib/keys';
import { NO_NODE, nodePaths, normalizeTag, pushCounts, useAccounts, useApplyTemplate, useAssets, useAssetTags, useCreateAsset, useFileAssets, useNewAccount, useNodes, usePlatforms, useSummary, useTemplates, type Asset, type AssetFilter, type Filing } from '../lib/inventory';
import { credentialTypeOf, noSecret, secretBody, type CredentialType, type SecretInput } from '../lib/secrets';
import { useSession } from '../lib/session';
import { useAccessibleIds } from '../lib/access';

type View = 'active' | 'disabled' | 'all';

/** The form that creates an asset; protocols default to the platform's. */
function NewAsset({ org, folder, accounts, secrets, onDone }: { org: string; /** The folder shown, proposed for the asset. */ folder: string; accounts: boolean; secrets: boolean; onDone: (id?: string) => void }) {
  const t = useT();
  const platforms = usePlatforms();
  const nodes = useNodes(org);
  const create = useCreateAsset(org);
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [platform, setPlatform] = useState('linux');
  const [node, setNode] = useState(folder);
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

/** Opens the folders, to pick the one assets go to. */
function FileButton({ org, words, onPick }: { org: string; /** Named in words, not by its symbol alone. */ words?: boolean; onPick: (node: string, path: string) => void }) {
  const t = useT();
  return (
    <Pop label={t('file.to')} button={({ open, toggle }) => words ? (
      <button type="button" className="btn" aria-expanded={open} onClick={toggle}>
        <Icon id="folder" size={14} />
        <span className="cap">{t('file.to')}</span>
      </button>
    ) : <IconBtn id="folder" label={t('file.to')} aria-expanded={open} onClick={toggle} />}>
      {(close) => <FolderPick org={org} none={t('nodes.unfiled')} onPick={(id, path) => { close(); onPick(id, path); }} />}
    </Pop>
  );
}

/** What the pointer carries while assets are dragged: their name, or how many. */
function dragLabel(e: DragEvent, text: string) {
  if (typeof e.dataTransfer.setDragImage !== 'function') return;
  const el = document.createElement('div');
  el.className = 'drag-label';
  el.textContent = text;
  document.body.append(el);
  e.dataTransfer.setDragImage(el, -12, -4);
  setTimeout(() => { el.remove(); }, 0);
}

/** The asset picked in the list, beside it: where it is, its accounts, and the way to its page and to a session. */
function AssetSheet({ org, asset, platform, folder, onFile, onClose }: { org: string; asset: Asset; platform: string; folder: string; onFile?: ((node: string, path: string) => void) | undefined; onClose: () => void }) {
  const t = useT();
  const { permissions } = useSession();
  const accounts = useAccounts(org, asset.id, permissions.has('accounts:read') || permissions.has('installation:organizations:read'));
  const mine = useAccessibleIds(org).data?.has(asset.id) === true;
  const facts: [IconId, string, string][] = [
    ['relays', t('assets.address'), asset.address],
    ['term', t('assets.protocols'), asset.protocols.map((p) => `${p.name}:${String(p.port)}`).join(' ')],
    ...(folder ? [['folder', t('assets.node'), folder.replaceAll('/', ' / ')] satisfies [IconId, string, string]] : []),
  ];
  return (
    <aside className="sheet" aria-label={asset.name}>
      <div className="sheet-head">
        <AssetIcon platform={asset.platform} size={18} label={platform} />
        <b>{asset.name}</b>
        <StateDot status={asset.status} />
        <IconBtn id="x" label={t('common.close')} className="end" onClick={onClose} />
      </div>
      <ul className="facts">
        {facts.map(([icon, label, value]) => (
          <li key={label} title={label}>
            <Icon id={icon} />
            <span>{value}</span>
          </li>
        ))}
        {accounts.data?.items.map((c) => (
          <li key={c.id} title={t('accounts.title')} className={c.status === 'active' ? undefined : 'f'}>
            <Icon id="users" />
            <span>{c.username}</span>
          </li>
        ))}
      </ul>
      <div className="sheet-acts">
        {mine && (
          <Link className="ib pri" to={`/terminal?asset=${asset.id}`} target="_blank" rel="noopener" title={t('acc.connectTo', { asset: asset.name })} aria-label={t('acc.connectTo', { asset: asset.name })}>
            <Icon id="term" />
          </Link>
        )}
        <Link className="ib" to={`/admin/assets/${asset.id}`} title={t('keys.open')} aria-label={t('keys.open')}>
          <Icon id="edit" />
        </Link>
        {onFile && <FileButton org={org} onPick={onFile} />}
      </div>
    </aside>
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
  const [view, setView] = useState<View>('all');
  const [platform, setPlatform] = useState('');
  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const [sel, setSel] = useState(0);
  // The row the keys are on shows once they are used; the row clicked opens its sheet.
  const [moved, setMoved] = useState(false);
  const [opened, setOpened] = useState('');
  const filterRef = useRef<HTMLInputElement>(null);
  const creating = params.get('new') === '1' && canWrite;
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
    ...(node ? { node_id: node === UNFILED ? NO_NODE : node } : {}),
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
  // In the list, a folder's own name is enough, unless another has the same.
  const folderLabel = (id: string) => {
    const same = (nodes.data?.items ?? []).filter((n) => n.name === nodes.data?.items.find((x) => x.id === id)?.name);
    return same.length === 1 ? same[0]?.name : paths.get(id)?.replaceAll('/', ' / ');
  };
  const items = assets.data?.items ?? [];
  const selected = Math.min(sel, Math.max(items.length - 1, 0));
  const platformName = (id: string) => platforms.data?.items.find((p) => p.id === id)?.display_name ?? id;
  const next = assets.data?.next_cursor;
  const s = summary.data;

  // Filing: the assets ticked (of the list shown, forgotten with its filter),
  // what is dragged, and the last move, which can be undone.
  const file = useFileAssets(orgId);
  const [ticks, setTicks] = useState<{ key: string; assets: readonly Asset[] }>({ key: '', assets: [] });
  const ticked = ticks.key === filterKey ? ticks.assets : [];
  const setTicked = (list: readonly Asset[]) => { setTicks({ key: filterKey, assets: list }); };
  const lastTick = useRef(-1);
  const [dragged, setDragged] = useState<Dragged>(null);
  const [filed, setFiled] = useState<{ text: string; undo: readonly Filing[]; error: unknown } | null>(null);
  const isTicked = (a: Asset) => ticked.some((x) => x.id === a.id);
  const tick = (i: number, range: boolean) => {
    const a = items[i];
    if (!a) return;
    const on = !isTicked(a);
    const from = range && lastTick.current >= 0 ? lastTick.current : i;
    const part = items.slice(Math.min(from, i), Math.max(from, i) + 1);
    const rest = ticked.filter((x) => !part.some((y) => y.id === x.id));
    setTicked(on ? [...rest, ...part] : rest);
    lastTick.current = i;
  };
  const allTicked = items.length > 0 && items.every(isTicked);
  const tickPage = () => {
    const rest = ticked.filter((x) => !items.some((y) => y.id === x.id));
    setTicked(allTicked ? rest : [...rest, ...items]);
  };
  const fileIn = (list: readonly Asset[], to: string, path: string) => {
    const moves = list.filter((a) => (a.node_id ?? NO_NODE) !== to);
    if (moves.length === 0 || file.isPending) return;
    file.mutate(moves.map((a) => ({ id: a.id, node_id: to })), {
      onSuccess: ({ done, error }) => {
        const left = moves.filter((a) => !done.has(a.id));
        const n = done.size;
        const said = n === 0 ? '' : to === NO_NODE ? t('file.out', { n }) : t('file.done', { n, path: path.replaceAll('/', ' / ') });
        setFiled({
          text: [said, left.length > 0 ? t('file.failed', { n: left.length }) : ''].filter(Boolean).join(' · '),
          undo: moves.filter((a) => done.has(a.id)).map((a) => ({ id: a.id, node_id: a.node_id ?? NO_NODE })),
          error,
        });
        setTicked(left);
      },
    });
  };
  const undo = (moves: readonly Filing[]) => {
    setFiled(null);
    file.mutate(moves, {
      onSuccess: ({ done, error }) => {
        if (error !== null) setFiled({ text: t('file.failed', { n: moves.length - done.size }), undo: [], error });
      },
    });
  };
  useEffect(() => {
    if (!filed || filed.error !== null) return;
    const end = setTimeout(() => { setFiled(null); }, 15000);
    return () => { clearTimeout(end); };
  }, [filed]);

  const setFlag = (flag: 'new' | 'import' | 'csv', on: boolean) => {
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
    j: () => { setMoved(true); setOpened(''); setSel(Math.min(selected + 1, items.length - 1)); },
    k: () => { setMoved(true); setOpened(''); setSel(Math.max(selected - 1, 0)); },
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

  const dots = [
    { id: 'active', label: t('assets.viewActive'), n: s?.assets_active },
    { id: 'disabled', label: t('assets.viewDisabled'), n: s?.assets_disabled },
  ] as const;
  const sheet = items.find((a) => a.id === opened);

  return (
    <>
      <div className="head">
        <h1>{t('assets.title')}</h1>
        <span className="f">{s ? fmt.number(s.assets_active + s.assets_disabled) : ''}</span>
        <label className="search">
          <Icon id="inspect" size={15} />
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
        </label>
        <datalist id="assets-search-tags">
          {(tagList.data?.items ?? []).filter((c) => !tags.includes(c.tag)).map((c) => <option key={c.tag} value={`tag:${c.tag}`} />)}
        </datalist>
        <span className="r">
          <Pop
            label={t('common.more')}
            className="more-pop"
            button={({ open, toggle }) => <IconBtn id="imp" label={`${t('assets.importCsv')}, ${t('assets.exportCsv')}`} aria-expanded={open} onClick={toggle} />}
          >
            {(close) => (
              <>
                {canWrite && <button type="button" onClick={() => { close(); setFlag('csv', true); }}>{t('assets.importCsv')}</button>}
                {canWrite && <button type="button" onClick={() => { close(); setFlag('import', true); }}>{t('assets.importHv')}</button>}
                <button type="button" disabled={exporting || orgId === ''} onClick={() => { close(); doExport(); }}>{t('assets.exportCsv')}</button>
              </>
            )}
          </Pop>
          {canWrite && <IconBtn id="plus" label={t('assets.new')} className="pri" onClick={() => { setCreating(true); }} />}
        </span>
      </div>
      <div className="filter">
        <span className="kinds" role="group" aria-label={t('assets.platform')}>
          {platforms.data?.items.map((p) => (
            <button key={p.id} type="button" className={`ib${platform === p.id ? ' on' : ''}`} aria-pressed={platform === p.id} title={p.display_name} aria-label={p.display_name} onClick={() => { setPlatform(platform === p.id ? '' : p.id); }}>
              <AssetIcon platform={p.id} size={16} />
            </button>
          ))}
        </span>
        <Pop label={t('zones.filterAssets')} className="zone-pop" button={({ open, toggle }) => <IconBtn id="zones" label={t('zones.filterAssets')} className={zone ? 'on' : ''} aria-expanded={open} onClick={toggle} />}>
          {() => <ZoneCombo org={orgId} id="assets-zone" label={t('zones.filterAssets')} value={zone} onChange={setZone} />}
        </Pop>
        <TagChips tags={tags} onRemove={(tag) => { setTags(tags.filter((x) => x !== tag)); }} />
        <span className="dots end" role="group" aria-label={t('assets.view')}>
          {dots.map((d) => (
            <button key={d.id} type="button" className={view === d.id ? 'on' : undefined} aria-pressed={view === d.id} title={d.label} aria-label={`${d.label} ${d.n === undefined ? '' : String(d.n)}`.trim()} onClick={() => { setView(view === d.id ? 'all' : d.id); }}>
              <span className={`sdot${d.id === 'active' ? '' : ' off'}`} aria-hidden="true" />
              {d.n === undefined ? '·' : fmt.number(d.n)}
            </button>
          ))}
        </span>
      </div>
      {exportError !== null && <ErrorLine error={exportError} />}
      {importingCsv && <AssetCsvImport org={orgId} onClose={() => { setFlag('csv', false); }} />}
      {importing && <HypervisorImport org={orgId} onClose={() => { setFlag('import', false); }} />}
      {creating && (
        <NewAsset
          org={orgId}
          folder={paths.has(node) ? node : ''}
          accounts={canWriteAccounts}
          secrets={canWriteSecrets}
          onDone={(id) => {
            setCreating(false);
            if (id) void navigate(id);
          }}
        />
      )}
      <div className={`list-split${sheet ? ' with-sheet' : ''}`}>
        <Folders
          org={orgId}
          value={node}
          onChange={setNode}
          canWrite={canWrite}
          total={s ? s.assets_active + s.assets_disabled : undefined}
          dragged={dragged}
          onDragged={setDragged}
          onFile={fileIn}
        />
        <div className="acct-main">
          {assets.isError && <ErrorLine error={assets.error} />}
          {assets.isPending ? (
            <Loading />
          ) : (
            <div className="wrap">
              <table>
                <thead>
                  <tr>
                    {canWrite && (
                      <th className="tick">
                        <input type="checkbox" aria-label={t('file.pickAll')} checked={allTicked} disabled={items.length === 0} onChange={tickPage} />
                      </th>
                    )}
                    {ticked.length > 0 ? (
                      <th colSpan={5}>
                        <span className="ticked">
                          <b>{t('file.picked', { n: ticked.length })}</b>
                          <FileButton org={orgId} words onPick={(id, path) => { fileIn(ticked, id, path); }} />
                          <IconBtn id="x" label={t('common.cancel')} onClick={() => { setTicked([]); }} />
                        </span>
                      </th>
                    ) : (
                      <>
                        <th>{t('assets.name')}</th>
                        <th>{t('assets.address')}</th>
                        <th>{t('assets.protocols')}</th>
                        <th>{t('assets.node')}</th>
                        <th>{t('tags.title')}</th>
                      </>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {items.length === 0 && (
                    <tr>
                      <td colSpan={canWrite ? 6 : 5} className="empty">
                        {debounced || platform || node || zone || tags.length > 0 || view !== 'all' ? t('assets.noMatch') : t('dash.empty')}
                      </td>
                    </tr>
                  )}
                  {items.map((a, i) => (
                    <tr
                      key={a.id}
                      className={`row${a.id === opened || (opened === '' && moved && i === selected) ? ' sel' : ''}`}
                      aria-selected={i === selected}
                      draggable={canWrite}
                      onDragStart={(e) => {
                        const list = isTicked(a) ? ticked : [a];
                        e.dataTransfer.effectAllowed = 'move';
                        e.dataTransfer.setData('text/plain', list.map((x) => x.name).join('\n'));
                        dragLabel(e, list.length === 1 ? a.name : t('file.picked', { n: list.length }));
                        setDragged({ kind: 'assets', assets: list });
                      }}
                      onDragEnd={() => { setDragged(null); }}
                      onClick={() => {
                        setSel(i);
                        setOpened(a.id === opened ? '' : a.id);
                      }}
                    >
                      {canWrite && (
                        <td className="tick" onClick={(e) => { e.stopPropagation(); }}>
                          <input
                            type="checkbox"
                            aria-label={t('file.pick', { name: a.name })}
                            checked={isTicked(a)}
                            onChange={(e) => { tick(i, (e.nativeEvent as MouseEvent).shiftKey); }}
                          />
                        </td>
                      )}
                      <td>
                        <span className="name-cell">
                          <StateDot status={a.status} />
                          <AssetIcon platform={a.platform} size={17} label={platformName(a.platform)} />
                          <a
                            href={a.id}
                            draggable={false}
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              void navigate(a.id);
                            }}
                          >
                            {a.name}
                          </a>
                          {a.pending_deletion && <span className="hi">{t('assets.del.pending')}</span>}
                        </span>
                      </td>
                      <td className="d">{a.address}</td>
                      <td className="d">{a.protocols.map((p) => `${p.name}:${String(p.port)}`).join(' ')}</td>
                      <td>
                        {a.node_id && paths.has(a.node_id) && (
                          <button type="button" className="in-folder" title={paths.get(a.node_id)} onClick={(e) => { e.stopPropagation(); setNode(a.node_id ?? ''); }}>
                            {folderLabel(a.node_id)}
                          </button>
                        )}
                      </td>
                      <td>
                        <TagChips tags={a.tags} onPick={(tag) => { if (!tags.includes(tag)) setTags([...tags, tag]); }} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        {sheet && <AssetSheet org={orgId} asset={sheet} platform={platformName(sheet.platform)} folder={sheet.node_id ? (paths.get(sheet.node_id) ?? '') : ''} onFile={canWrite ? (id, path) => { fileIn([sheet], id, path); } : undefined} onClose={() => { setOpened(''); }} />}
      </div>
      {filed && (
        <div className="filed" role="status">
          <span>{filed.text}</span>
          {filed.undo.length > 0 && <button type="button" className="btn" onClick={() => { undo(filed.undo); }}>{t('file.undo')}</button>}
          <IconBtn id="x" size={14} label={t('common.close')} onClick={() => { setFiled(null); }} />
          {filed.error !== null && <ErrorLine error={filed.error} />}
        </div>
      )}
      <Pager page={cursors.length + 1} onPrev={cursors.length > 0 ? () => { setCursors((c) => c.slice(0, -1)); } : undefined} onNext={next ? () => { setCursors((c) => [...c, next]); } : undefined} />
    </>
  );
}
