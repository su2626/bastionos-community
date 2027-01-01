// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { RequestDeletion } from '../components/AssetDeletion';
import { AssetIcon } from '../components/AssetIcon';
import { Icon, IconBtn } from '../components/Icon';
import type { IconId } from '../components/icons';
import { NoAccessList } from '../components/NoAccess';
import { ErrorLine, Loading } from '../components/ui';
import { useAccessWorkflow, useRequestTargets } from '../lib/accessRequests';
import {
  ACCESS_PAGE,
  accountsOf,
  defaultAccountOf,
  endsSoon,
  kindName,
  KINDS,
  openings,
  useFavoriteAssets,
  useLastAccounts,
  useMyAccess,
  useStored,
  type AccessAsset,
  type MyAccess,
  type Opening,
} from '../lib/access';
import { useNewDatabaseToken } from '../lib/databases';
import { useRdpFile } from '../lib/desktop';
import { useDebounced } from '../lib/debounce';
import { usePendingText } from '../lib/deletionRequests';
import { useLaunch, useLauncherChoice } from '../lib/launcher';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { notMember } from '../lib/targets';
import { folderRows } from '../lib/tree';
import { Issued } from './Databases';

/*
 * The workspace (« Mes accès »): every asset the user may open, whatever
 * the protocol, on one page, by folder. Each row says what the asset is
 * (its icon), the account it opens with, and has one symbol per way to
 * open it: a terminal, files, a desktop, the SQL workbench, a token
 * for a native client. Search, types and folders filter on the server, a
 * page at a time.
 */

type T = ReturnType<typeof useT>;

/** Key of the favourites among the folders: no folder's path holds it. */
const FAVORITES = '*';

function Star({ on, name, onClick }: { on: boolean; name: string; onClick: () => void }) {
  const t = useT();
  return (
    <button type="button" className={`star-btn${on ? ' on' : ''}`} aria-pressed={on} aria-label={t(on ? 'work.unfav' : 'work.fav', { asset: name })} onClick={onClick}>
      <Icon id="star" size={14} />
    </button>
  );
}

/** The folder of each asset, as a path of node names. */
function folderOf(data: MyAccess): (a: AccessAsset) => string {
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  return (a) => {
    const parts: string[] = [];
    for (let n = a.node_id ? byId.get(a.node_id) : undefined, i = 0; n && i < 64; n = n.parent_id ? byId.get(n.parent_id) : undefined, i++) parts.unshift(n.name);
    return parts.join('/');
  };
}

/** The folders that hold the user's assets, folded, searchable when they are many. */
function Folders({ data, value, onChange }: { data: MyAccess; value: string; onChange: (id: string) => void }) {
  const t = useT();
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [q, setQ] = useState('');
  const rows = folderRows(data.nodes, open, value, q);
  if (data.nodes.length === 0) return null;
  return (
    <nav className="work-tree" aria-label={t('work.tree')}>
      {data.nodes.length > 12 && (
        <input className="box tree-q" value={q} maxLength={100} placeholder={t('tree.search')} aria-label={t('tree.search')} onChange={(e) => { setQ(e.target.value); }} />
      )}
      <button type="button" className={`tree-all${value === '' ? ' on' : ''}`} aria-pressed={value === ''} onClick={() => { onChange(''); }}>
        {t('work.allFolders')}
      </button>
      {rows.map((r) => (
        <div key={r.id} className="tree-row" style={{ paddingLeft: `${String(4 + r.depth * 14)}px` }}>
          <button
            type="button"
            className="tree-fold"
            disabled={!r.hasChildren || r.forced}
            aria-label={r.name}
            aria-expanded={r.hasChildren ? r.open : undefined}
            onClick={() => {
              setOpen((o) => {
                const n = new Set(o);
                if (n.has(r.id)) n.delete(r.id);
                else n.add(r.id);
                return n;
              });
            }}
          >
            {r.hasChildren ? (r.open ? '▾' : '▸') : ''}
          </button>
          <button type="button" className={`tree-name${value === r.id ? ' on' : ''}${r.match ? ' hit' : ''}`} aria-pressed={value === r.id} onClick={() => { onChange(r.id); }}>
            {r.name}
          </button>
        </div>
      ))}
    </nav>
  );
}

/** The symbol of each way to open an asset. */
function openingIcon(o: Opening): IconId {
  if (o.launch) return 'client';
  if (o.rdpFile) return 'imp';
  if (o.token) return 'providers';
  if (o.id === 'sftp') return 'folder';
  if (o.id === 'rdp' || o.id === 'vnc') return 'screen';
  if (o.id === 'web') return 'relays';
  if (o.id.startsWith('sql-')) return 'databases';
  return 'term';
}

/** One way of opening, as a symbol: a page here, a link to a new tab, or a token asked for here. */
function OpenButton({ o, label, onOpen, onToken, onRdpFile, onLaunch, busy }: { o: Opening; label: string; onOpen: () => void; onToken: () => void; onRdpFile: () => void; onLaunch: () => void; busy: boolean }) {
  const t = useT();
  const cls = `ib${o.primary ? ' pri' : ''}`;
  const shown = { className: cls, title: t(o.label), 'aria-label': label };
  const icon = <Icon id={openingIcon(o)} />;
  if (o.href)
    return (
      <a {...shown} href={o.href} target="_blank" rel="noopener" onClick={onOpen}>
        {icon}
      </a>
    );
  if (o.to)
    return (
      <Link {...shown} to={o.to} onClick={onOpen}>
        {icon}
      </Link>
    );
  return (
    <button type="button" {...shown} disabled={busy} onClick={o.launch ? onLaunch : o.rdpFile ? onRdpFile : onToken}>
      {icon}
    </button>
  );
}

interface Stores {
  favs: ReturnType<typeof useFavoriteAssets>;
  accounts: ReturnType<typeof useLastAccounts>;
}

function Row({ org, asset, t, issue, rdp, launch, launcher, stores }: { org: string; asset: AccessAsset; t: T; issue: ReturnType<typeof useNewDatabaseToken>; rdp: ReturnType<typeof useRdpFile>; launch: ReturnType<typeof useLaunch>; launcher: boolean; stores: Stores }) {
  const { last, remember } = stores.accounts;
  const { favs } = stores;
  const accounts = accountsOf(asset);
  const [chosen, setChosen] = useState(() => defaultAccountOf(asset, last[asset.id])?.id ?? '');
  const account = accounts.find((c) => c.id === chosen) ?? accounts[0];
  const ways = account ? openings(asset, account.id, launcher) : [];
  const ends = account ? endsSoon(asset, account.id) : undefined;
  const df = useDateFormat();
  const pendingText = usePendingText();
  const [asking, setAsking] = useState(false);
  const pending = asset.pending_deletion;
  const pick = (id: string) => {
    setChosen(id);
    remember(asset.id, id);
  };
  return (
    <li className="work-row">
      <AssetIcon platform={asset.platform} size={18} label={kindName(asset.platform, t)} />
      <div className="work-name">
        <b>{asset.name}</b>
        <Star on={favs.has(asset.id)} name={asset.name} onClick={() => { favs.toggle({ asset: asset.id, name: asset.name, platform: asset.platform }); }} />
        {!pending && (
          <button type="button" className="star-btn" title={t('assets.del.ask')} aria-label={t('assets.del.askTitle', { name: asset.name })} onClick={() => { setAsking(true); }}>
            <Icon id="trash" size={14} />
          </button>
        )}
      </div>
      <span className="work-addr">
        {asset.address}
        {pending && <span className="hi" title={pendingText(pending)}> {t('assets.del.pending')}</span>}
        {ends && <span className="hi" title={t('work.endsHint')}> {t('work.endsOn', { when: df.dateTime(ends) })}</span>}
      </span>
      <div className="work-acct">
        {accounts.length > 1 ? (
          <select value={account?.id ?? ''} aria-label={t('work.accountsOf', { asset: asset.name })} onChange={(e) => { pick(e.target.value); }}>
            {accounts.map((c) => (
              <option key={c.id} value={c.id}>
                {c.username}
              </option>
            ))}
          </select>
        ) : (
          account?.username
        )}
      </div>
      <div className="work-open">
        {ways.length === 0 ? (
          <span className="f">{t('work.nothing')}</span>
        ) : (
          ways.map((o) => (
            <OpenButton
              key={o.id}
              o={o}
              busy={o.launch ? launch.isPending : o.rdpFile ? rdp.isPending : issue.isPending}
              label={t('work.openFor', { what: t(o.label), asset: asset.name, account: account?.username ?? '' })}
              onOpen={() => {
                if (account) remember(asset.id, account.id);
              }}
              onToken={() => {
                if (!account) return;
                remember(asset.id, account.id);
                issue.mutate({ asset: asset.name, account: account.username, ttl_minutes: 480 });
              }}
              onRdpFile={() => {
                if (!account || (o.protocol !== 'rdp' && o.protocol !== 'vnc')) return;
                remember(asset.id, account.id);
                issue.reset();
                rdp.mutate({ asset: asset.name, account: account.username, mode: o.protocol });
              }}
              onLaunch={() => {
                if (!account || !o.launch) return;
                remember(asset.id, account.id);
                issue.reset();
                rdp.reset();
                launch.mutate({ asset: asset.name, account: account.username, kind: o.launch });
              }}
            />
          ))
        )}
      </div>
      {asking && <RequestDeletion org={org} asset={asset} onClose={() => { setAsking(false); }} />}
    </li>
  );
}

interface Group {
  key: string;
  name: string;
  items: AccessAsset[];
}

/** The assets by folder, the folders by path; those without one last. */
function byFolder(items: AccessAsset[], folder: (a: AccessAsset) => string, none: string): Group[] {
  const groups = new Map<string, AccessAsset[]>();
  for (const a of items) {
    const f = folder(a);
    groups.set(f, [...(groups.get(f) ?? []), a]);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (a === '' ? 1 : b === '' ? -1 : a.localeCompare(b)))
    .map(([key, list]) => ({ key, name: key ? key.replaceAll('/', ' / ') : none, items: list }));
}

function Access({ org, total }: { org: string; total: number | undefined }) {
  const t = useT();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const [platforms, setPlatforms] = useState<string[]>([]);
  const [node, setNode] = useState('');
  const [offset, setOffset] = useState(0);
  const access = useMyAccess(org, { q, platforms, node, offset });
  const issue = useNewDatabaseToken(org);
  const rdp = useRdpFile(org);
  const launch = useLaunch(org);
  const launcher = useLauncherChoice();
  const fmt = useDateFormat();
  const stores: Stores = { favs: useFavoriteAssets(org), accounts: useLastAccounts(org) };
  const [shut, setShut] = useStored<string[]>(`bastionos.work.shut.${org}`, []);
  const data = access.data;
  const reset = () => { setOffset(0); };
  if (access.isError && !data) {
    return (
      <>
        <div className="head">
          <h1>{t('work.title')}</h1>
        </div>
        {notMember(access.error) ? <p className="d">{t('acc.notMember')}</p> : <ErrorLine error={access.error} />}
      </>
    );
  }
  if (!data) return <Loading />;
  const empty = data.total === 0 && q === '' && platforms.length === 0 && node === '';
  const folder = folderOf(data);
  const kinds = [...KINDS, ...Object.keys(data.platforms).filter((p) => !(KINDS as readonly string[]).includes(p))].filter((k) => (data.platforms[k] ?? 0) > 0 || platforms.includes(k));
  const all = Object.values(data.platforms).reduce((a, b) => a + b, 0);
  const filtered = q !== '' || platforms.length > 0 || node !== '';
  // Favourites first, as long as nothing is searched; one that is on another page is found by its name.
  const favs = filtered ? [] : stores.favs.favs;
  const starred = data.items.filter((a) => favs.some((f) => f.asset === a.id));
  const elsewhere = data.total > ACCESS_PAGE ? favs.filter((f) => !data.items.some((a) => a.id === f.asset)) : [];
  const groups: Group[] = [
    ...(starred.length + elsewhere.length > 0 ? [{ key: FAVORITES, name: t('work.favorites'), items: starred }] : []),
    ...byFolder(data.items, folder, t('work.noFolder')),
  ];
  const paged = all > ACCESS_PAGE;
  return (
    <>
      <div className="head">
        <h1>{t('work.title')}</h1>
        <span className="f">{total ?? ''}</span>
        {!empty && (
          <>
            <label className="search">
              <Icon id="inspect" size={15} />
              <input
                type="search"
                value={text}
                maxLength={200}
                placeholder={t('work.search')}
                aria-label={t('work.searchLabel')}
                onChange={(e) => { setText(e.target.value); reset(); }}
              />
            </label>
            <div className="kinds" role="group" aria-label={t('work.kinds')}>
              {kinds.map((k) => {
                const on = platforms.includes(k);
                const name = `${kindName(k, t)} · ${String(data.platforms[k] ?? 0)}`;
                return (
                  <button
                    key={k}
                    type="button"
                    className={`ib${on ? ' on' : ''}`}
                    aria-pressed={on}
                    title={name}
                    aria-label={name}
                    onClick={() => {
                      setPlatforms(on ? platforms.filter((x) => x !== k) : [...platforms, k]);
                      reset();
                    }}
                  >
                    <AssetIcon platform={k} size={16} />
                  </button>
                );
              })}
            </div>
          </>
        )}
        <span className="r">
          {!launcher.inClient && (
            <IconBtn id="client" label={t('work.launcher.choice')} className={launcher.chosen ? 'on' : ''} aria-pressed={launcher.chosen} onClick={() => { launcher.set(!launcher.chosen); }} />
          )}
          <Link className="ib" to="/databases" title={t('cls.databases')} aria-label={t('cls.databases')}>
            <Icon id="databases" />
          </Link>
        </span>
      </div>
      {issue.data ? (
        <Issued token={issue.data} onClose={() => { issue.reset(); }} />
      ) : (
        issue.isError && <ErrorLine error={issue.error} />
      )}
      {rdp.data ? (
        <p className="d" role="status">
          {t('work.rdpFile.ready', { file: rdp.data.file, time: fmt.time(rdp.data.expiresAt) })}
        </p>
      ) : (
        rdp.isError && <ErrorLine error={rdp.error} />
      )}
      {launch.data ? (
        <p className="d" role="status">
          {t(launcher.inClient ? 'work.launcher.openingIn' : 'work.launcher.opening', { asset: launch.data.asset_name })}
        </p>
      ) : (
        launch.isError && <ErrorLine error={launch.error} />
      )}
      {empty ? (
        <NothingYet />
      ) : (
        <div className={paged ? 'work-split' : undefined}>
          {paged && <Folders data={data} value={node} onChange={(id) => { setNode(id); reset(); }} />}
          <div className="work-main" aria-busy={access.isFetching}>
            {data.items.length === 0 && <p className="d">{t('work.noMatch')}</p>}
            {groups.map((g) => {
              const closed = !filtered && shut.includes(g.key);
              return (
                <section key={g.key} aria-label={g.name}>
                  <button type="button" className="cat" aria-expanded={!closed} onClick={() => { setShut(closed ? shut.filter((x) => x !== g.key) : [...shut, g.key]); }}>
                    <Icon id={closed ? 'right' : 'down'} size={12} />
                    {g.name}
                    <span className="n">{g.key === FAVORITES ? favs.length : g.items.length}</span>
                  </button>
                  {!closed && (
                    <ul className="work-list">
                      {g.items.map((a) => (
                        <Row key={a.id} org={org} asset={a} t={t} issue={issue} rdp={rdp} launch={launch} launcher={launcher.enabled} stores={stores} />
                      ))}
                      {g.key === FAVORITES &&
                        elsewhere.map((f) => (
                          <li key={f.asset} className="work-row">
                            <AssetIcon platform={f.platform} size={18} label={kindName(f.platform, t)} />
                            <button type="button" className="work-name" aria-label={t('work.findFav', { name: f.name })} onClick={() => { setText(f.name); reset(); }}>
                              <b>{f.name}</b>
                            </button>
                          </li>
                        ))}
                    </ul>
                  )}
                </section>
              );
            })}
            {data.total > ACCESS_PAGE && (
              <div className="pager">
                <span className="r">
                  {t('work.range', { from: offset + 1, to: Math.min(offset + ACCESS_PAGE, data.total), total: data.total })}
                  <IconBtn id="left" label={t('work.prev')} disabled={offset === 0} onClick={() => { setOffset(Math.max(0, offset - ACCESS_PAGE)); }} />
                  <IconBtn id="right" label={t('work.next')} disabled={offset + ACCESS_PAGE >= data.total} onClick={() => { setOffset(offset + ACCESS_PAGE); }} />
                </span>
              </div>
            )}
            {data.truncated && <p className="f">{t('work.truncated')}</p>}
          </div>
        </div>
      )}
      <NoAccessList org={org} />
    </>
  );
}

/** The user's home: all my access, on one page. */
export function WorkspacePage() {
  const t = useT();
  const { org } = useSession();
  const total = useMyAccess(org?.id ?? '', { q: '', platforms: [], node: '', offset: 0 }, 1);
  if (org) return <Access key={org.id} org={org.id} total={total.data?.total} />;
  return (
    <>
      <div className="head">
        <h1>{t('work.title')}</h1>
      </div>
      <p className="d">{t('home.noOrg')}</p>
    </>
  );
}

/** No access yet: ask for one when a workflow lets the user, otherwise an administrator gives it. */
function NothingYet() {
  const t = useT();
  const { org } = useSession();
  const entitled = useAccessWorkflow()?.entitled ?? false;
  const targets = useRequestTargets(org?.id ?? '', '', entitled);
  if ((targets.data?.items.length ?? 0) === 0) return <p className="d">{t('work.empty')}</p>;
  return (
    <p className="d">
      {t('work.emptyAsk')}{' '}
      <Link className="btn pri" to="/requests?new=1">
        {t('areq.new')}
      </Link>
    </p>
  );
}
