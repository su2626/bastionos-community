// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { AssetIcon } from '../components/AssetIcon';
import { NoAccessList } from '../components/NoAccess';
import { ErrorLine, Loading } from '../components/ui';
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
  useRecentOpenings,
  type AccessAsset,
  type MyAccess,
  type Opening,
} from '../lib/access';
import { useNewDatabaseToken } from '../lib/databases';
import { useRdpFile } from '../lib/desktop';
import { useDebounced } from '../lib/debounce';
import { useLaunch, useLauncherChoice } from '../lib/launcher';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { notMember } from '../lib/targets';
import { folderRows } from '../lib/tree';
import { Issued } from './Databases';

/*
 * The workspace (« Mes accès »): every asset the user may open, whatever
 * the protocol, on one page. Each row says what the asset is (its icon),
 * where it is (its folder), the account it opens with, and one button per
 * way to open it: a terminal, files, a desktop, the SQL workbench, a token
 * for a native client. Search, types and folders filter on the server, a
 * page at a time.
 */

type T = ReturnType<typeof useT>;

function Star({ on, name, onClick }: { on: boolean; name: string; onClick: () => void }) {
  const t = useT();
  return (
    <button type="button" className={`star-btn${on ? ' on' : ''}`} aria-pressed={on} aria-label={t(on ? 'work.unfav' : 'work.fav', { asset: name })} onClick={onClick}>
      <svg width="14" height="14" viewBox="0 0 24 24" fill={on ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
        <path d="M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z" />
      </svg>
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

/** One way of opening, as a button: a link to a new tab, a page here, or a token asked for here. */
function OpenButton({ o, label, onOpen, onToken, onRdpFile, onLaunch, busy }: { o: Opening; label: string; onOpen: () => void; onToken: () => void; onRdpFile: () => void; onLaunch: () => void; busy: boolean }) {
  const t = useT();
  const cls = `btn${o.primary ? ' pri' : ''}`;
  if (o.href)
    return (
      <a className={cls} href={o.href} target="_blank" rel="noopener" aria-label={label} onClick={onOpen}>
        {t(o.label)}
      </a>
    );
  if (o.to)
    return (
      <Link className={cls} to={o.to} aria-label={label} onClick={onOpen}>
        {t(o.label)}
      </Link>
    );
  return (
    <button type="button" className={cls} aria-label={label} disabled={busy} onClick={o.launch ? onLaunch : o.rdpFile ? onRdpFile : onToken}>
      {t(o.label)}
    </button>
  );
}

interface Stores {
  recent: ReturnType<typeof useRecentOpenings>;
  favs: ReturnType<typeof useFavoriteAssets>;
  accounts: ReturnType<typeof useLastAccounts>;
}

function Row({ asset, folder, t, issue, rdp, launch, launcher, stores }: { asset: AccessAsset; folder: string; t: T; issue: ReturnType<typeof useNewDatabaseToken>; rdp: ReturnType<typeof useRdpFile>; launch: ReturnType<typeof useLaunch>; launcher: boolean; stores: Stores }) {
  const { last, remember } = stores.accounts;
  const { add } = stores.recent;
  const { favs } = stores;
  const accounts = accountsOf(asset);
  const [chosen, setChosen] = useState(() => defaultAccountOf(asset, last[asset.id])?.id ?? '');
  const account = accounts.find((c) => c.id === chosen) ?? accounts[0];
  const ways = account ? openings(asset, account.id, launcher) : [];
  const protocols = asset.access.map((p) => p.protocol.toUpperCase()).join(' · ');
  const ends = account ? endsSoon(asset, account.id) : undefined;
  const df = useDateFormat();
  const pick = (id: string) => {
    setChosen(id);
    remember(asset.id, id);
  };
  return (
    <li className="work-row">
      <AssetIcon platform={asset.platform} label={kindName(asset.platform, t)} />
      <div className="work-what">
        <div className="work-name">
          <b>{asset.name}</b>
          <Star on={favs.has(asset.id)} name={asset.name} onClick={() => { favs.toggle({ asset: asset.id, name: asset.name, platform: asset.platform }); }} />
        </div>
        <div className="work-meta">
          <span className="mono">{asset.address}</span>
          {folder && <span className="f">{folder}</span>}
          <span className="f">{protocols}</span>
          {ends && <span className="work-ends" title={t('work.endsHint')}>{t('work.endsOn', { when: df.dateTime(ends) })}</span>}
        </div>
      </div>
      <div className="work-acct" role={accounts.length > 1 ? 'radiogroup' : undefined} aria-label={t('work.accountsOf', { asset: asset.name })}>
        {accounts.length > 4 ? (
          <select className="box" value={account?.id ?? ''} aria-label={t('work.accountsOf', { asset: asset.name })} onChange={(e) => { pick(e.target.value); }}>
            {accounts.map((c) => (
              <option key={c.id} value={c.id}>
                {c.username}
              </option>
            ))}
          </select>
        ) : accounts.length > 1 ? (
          accounts.map((c) => (
            <button key={c.id} type="button" role="radio" aria-checked={c.id === account?.id} className={`seg${c.id === account?.id ? ' on' : ''}`} onClick={() => { pick(c.id); }}>
              {c.username}
            </button>
          ))
        ) : (
          <span className="mono">{account?.username}</span>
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
                if (!account) return;
                remember(asset.id, account.id);
                add({ asset: asset.id, name: asset.name, platform: asset.platform, account: account.id, username: account.username, opening: o.id,
                  protocol: o.protocol, label: o.label, ...(o.href ? { href: o.href } : {}), ...(o.to ? { to: o.to } : {}) });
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
    </li>
  );
}

/** Recent openings first, then favourites not opened lately: one click each. */
function Shortcuts({ stores, onFind }: { stores: Stores; onFind: (name: string) => void }) {
  const t = useT();
  const navigate = useNavigate();
  const { recent, add } = stores.recent;
  const { favs } = stores.favs;
  const fresh = favs.filter((f) => !recent.some((r) => r.asset === f.asset));
  if (recent.length === 0 && fresh.length === 0) return <p className="f work-hint">{t('work.noRecent')}</p>;
  return (
    <section className="work-quick" aria-label={t('work.recent')}>
      {recent.map((r) => (
        <div className="work-tile" key={`${r.asset}-${r.account}-${r.opening}`}>
          <AssetIcon platform={r.platform} size={18} label={kindName(r.platform, t)} />
          <span className="work-tile-t">
            <b>{r.name}</b>
            <span className="f">
              {r.username} · {t(r.label)}
            </span>
          </span>
          {r.href ? (
            <a className="btn" href={r.href} target="_blank" rel="noopener" onClick={() => { add(r); }}>
              {t('work.open')}
            </a>
          ) : r.to ? (
            <button type="button" className="btn" onClick={() => { add(r); void navigate(r.to ?? '/'); }}>
              {t('work.open')}
            </button>
          ) : null}
        </div>
      ))}
      {fresh.map((f) => (
        <div className="work-tile fav" key={f.asset}>
          <AssetIcon platform={f.platform} size={18} label={kindName(f.platform, t)} />
          <span className="work-tile-t">
            <b>{f.name}</b>
            <span className="f">{t('work.favorites')}</span>
          </span>
          <button type="button" className="btn" aria-label={t('work.findFav', { name: f.name })} onClick={() => { onFind(f.name); }}>
            {t('work.find')}
          </button>
        </div>
      ))}
    </section>
  );
}

function Access({ org }: { org: string }) {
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
  const stores: Stores = { recent: useRecentOpenings(org), favs: useFavoriteAssets(org), accounts: useLastAccounts(org) };
  const data = access.data;
  const reset = () => { setOffset(0); };
  if (access.isError && !data) {
    return notMember(access.error) ? <p className="d pad">{t('acc.notMember')}</p> : <ErrorLine error={access.error} />;
  }
  if (!data) return <Loading />;
  const empty = data.total === 0 && q === '' && platforms.length === 0 && node === '';
  const folder = folderOf(data);
  const kinds = [...KINDS, ...Object.keys(data.platforms).filter((p) => !(KINDS as readonly string[]).includes(p))].filter((k) => (data.platforms[k] ?? 0) > 0 || platforms.includes(k));
  const all = Object.values(data.platforms).reduce((a, b) => a + b, 0);
  return (
    <>
      <Shortcuts
        stores={stores}
        onFind={(name) => {
          // A favorite never opened yet: its row, with its accounts and openings.
          setText(name);
          setPlatforms([]);
          setNode('');
          reset();
        }}
      />
      {issue.data ? (
        <Issued token={issue.data} onClose={() => { issue.reset(); }} />
      ) : (
        issue.isError && <ErrorLine error={issue.error} />
      )}
      {rdp.data ? (
        <p className="d work-hint" role="status">
          {t('work.rdpFile.ready', { file: rdp.data.file, time: fmt.time(rdp.data.expiresAt) })}
        </p>
      ) : (
        rdp.isError && <ErrorLine error={rdp.error} />
      )}
      {launch.data ? (
        <p className="d work-hint" role="status">
          {t(launcher.inClient ? 'work.launcher.openingIn' : 'work.launcher.opening', { asset: launch.data.asset_name })}
        </p>
      ) : (
        launch.isError && <ErrorLine error={launch.error} />
      )}
      {!launcher.inClient && (
        <label className="d work-hint">
          <input type="checkbox" checked={launcher.chosen} onChange={(e) => { launcher.set(e.target.checked); }} /> {t('work.launcher.choice')}
        </label>
      )}
      {empty ? (
        <p className="d work-hint">{t('work.empty')}</p>
      ) : (
        <section className="work-panel" aria-label={t('work.title')}>
          <div className="work-bar">
            <input
              className="box work-q"
              type="search"
              value={text}
              maxLength={200}
              placeholder={t('work.search')}
              aria-label={t('work.searchLabel')}
              onChange={(e) => { setText(e.target.value); reset(); }}
            />
            <div className="work-kinds" role="group" aria-label={t('work.kinds')}>
              <button type="button" className={`kind${platforms.length === 0 ? ' on' : ''}`} aria-pressed={platforms.length === 0} onClick={() => { setPlatforms([]); reset(); }}>
                {t('work.allKinds')} <span className="n">{all}</span>
              </button>
              {kinds.map((k) => {
                const on = platforms.includes(k);
                return (
                  <button
                    key={k}
                    type="button"
                    className={`kind${on ? ' on' : ''}`}
                    aria-pressed={on}
                    onClick={() => {
                      setPlatforms(on ? platforms.filter((x) => x !== k) : [...platforms, k]);
                      reset();
                    }}
                  >
                    <AssetIcon platform={k} size={14} /> {kindName(k, t)} <span className="n">{data.platforms[k] ?? 0}</span>
                  </button>
                );
              })}
            </div>
          </div>
          <div className={`work-split${data.nodes.length === 0 ? ' flat' : ''}`}>
            <Folders data={data} value={node} onChange={(id) => { setNode(id); reset(); }} />
            <div className="work-main">
              {data.items.length === 0 ? (
                <p className="d work-hint">{t('work.noMatch')}</p>
              ) : (
                <ul className="work-list" aria-busy={access.isFetching}>
                  {data.items.map((a) => (
                    <Row key={a.id} asset={a} folder={folder(a)} t={t} issue={issue} rdp={rdp} launch={launch} launcher={launcher.enabled} stores={stores} />
                  ))}
                </ul>
              )}
              {data.total > ACCESS_PAGE && (
                <div className="work-pager">
                  <span className="d">{t('work.range', { from: offset + 1, to: Math.min(offset + ACCESS_PAGE, data.total), total: data.total })}</span>
                  <button type="button" className="btn" disabled={offset === 0} onClick={() => { setOffset(Math.max(0, offset - ACCESS_PAGE)); }}>
                    ‹ {t('work.prev')}
                  </button>
                  <button type="button" className="btn" disabled={offset + ACCESS_PAGE >= data.total} onClick={() => { setOffset(offset + ACCESS_PAGE); }}>
                    {t('work.next')} ›
                  </button>
                </div>
              )}
              {data.truncated && <p className="f work-hint">{t('work.truncated')}</p>}
            </div>
          </div>
        </section>
      )}
      <NoAccessList org={org} className="work-noacc" />
    </>
  );
}

/** The workspace's home in both skins: all my access, on one page. */
export function WorkspacePage() {
  const t = useT();
  const fmt = useDateFormat();
  const { session, org } = useSession();
  const total = useMyAccess(org?.id ?? '', { q: '', platforms: [], node: '', offset: 0 }, 1);
  return (
    <div className="work">
      <div className="head">
        <h1>{t('work.title')}</h1>
        <span className="d">{total.data ? t('work.count', { n: total.data.total }) : ''}</span>
        <span className="r d">{t('home.sessionUntil', { time: fmt.time(session.expires_at) })}</span>
      </div>
      {!org ? <p className="d pad">{t('home.noOrg')}</p> : <Access key={org.id} org={org.id} />}
    </div>
  );
}
