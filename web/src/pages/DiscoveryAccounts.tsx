// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import {
  FOUND_STATES,
  useAccountActions,
  useAccountHosts,
  useAccountJobs,
  useAccountRuns,
  useFoundAccounts,
  type AccountJob,
  type AccountJobInput,
  type AccountRun,
  type FoundAccount,
  type FoundState,
} from '../lib/discovery';
import { useDateFormat, useT } from '../lib/i18n';
import { nodePaths, useNodes } from '../lib/inventory';
import type { Key } from '../lib/messages';
import { useAllAssets } from '../lib/policies';

// The platforms a scan reads (ADR-0140).
const SCANNED = new Set(['linux', 'unix']);

function JobEditor({ org, job, onDone }: { org: string; job: AccountJob | undefined; onDone: () => void }) {
  const t = useT();
  const { save } = useAccountActions(org);
  const nodes = useNodes(org);
  const assets = useAllAssets(org);
  const paths = [...nodePaths(nodes.data?.items ?? []).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const hosts = (assets.data?.items ?? []).filter((a) => SCANNED.has(a.platform)).sort((a, b) => a.name.localeCompare(b.name));
  const [name, setName] = useState(job?.name ?? '');
  const [all, setAll] = useState(job?.all_assets ?? false);
  const [nodeIds, setNodeIds] = useState<string[]>(job?.node_ids ?? []);
  const [assetIds, setAssetIds] = useState<string[]>(job?.asset_ids ?? []);
  const [active, setActive] = useState((job?.status ?? 'active') === 'active');
  const [hours, setHours] = useState(String((job?.interval_minutes ?? 0) / 60));
  const [filter, setFilter] = useState('');
  const toggle = (ids: string[], id: string) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]);
  const shown = hosts.filter((a) => filter === '' || a.name.toLowerCase().includes(filter.toLowerCase()) || assetIds.includes(a.id));
  const empty = !all && nodeIds.length === 0 && assetIds.length === 0;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const h = Math.round(Number(hours));
    const body: AccountJobInput = {
      name: name.trim(),
      all_assets: all,
      node_ids: all ? [] : nodeIds,
      asset_ids: all ? [] : assetIds,
      status: active ? 'active' : 'disabled',
      interval_minutes: Number.isFinite(h) && h > 0 ? Math.min(h, 720) * 60 : 0,
    };
    save.mutate({ ...(job ? { id: job.id } : {}), body }, { onSuccess: onDone });
  };
  const title = job ? t('dacc.editTitle', { name: job.name }) : t('dacc.new');
  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
      </div>
      <label htmlFor="dj-name" className="d">
        {t('disc.name')}
      </label>
      <input id="dj-name" className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={all} onChange={(e) => { setAll(e.target.checked); }} />
        {t('dacc.allAssets')}
      </label>
      {!all && (
        <>
          <span className="d">{t('dacc.nodes')}</span>
          <span className="dacc-pick">
            {paths.length === 0 && <span className="f">—</span>}
            {paths.map(([id, path]) => (
              <label key={id} className="check">
                <input type="checkbox" checked={nodeIds.includes(id)} onChange={() => { setNodeIds((v) => toggle(v, id)); }} />
                {path}
              </label>
            ))}
          </span>
          <span className="d">{t('dacc.assets')}</span>
          <span className="dacc-pick">
            <input className="box" type="search" aria-label={t('dacc.assetSearch')} placeholder={t('dacc.assetSearch')} value={filter} onChange={(e) => { setFilter(e.target.value); }} />
            {assets.isPending && <Loading />}
            {shown.slice(0, 200).map((a) => (
              <label key={a.id} className="check">
                <input type="checkbox" checked={assetIds.includes(a.id)} onChange={() => { setAssetIds((v) => toggle(v, a.id)); }} />
                {a.name} <span className="f">{a.address}</span>
              </label>
            ))}
          </span>
        </>
      )}
      <label htmlFor="dj-hours" className="d">
        {t('dacc.every')}
      </label>
      <span>
        <input id="dj-hours" className="box hm" type="number" min={0} max={720} value={hours} onChange={(e) => { setHours(e.target.value); }} />{' '}
        <span className="f">{t('dacc.everyNote')}</span>
      </span>
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('disc.active')}
      </label>
      {save.isError && (
        <div className="full">
          <ErrorLine error={save.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={save.isPending || empty}>
          {job ? t('common.save') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function RunStatus({ run }: { run: Pick<AccountRun, 'status' | 'failed'> }) {
  const t = useT();
  const tone = run.status === 'succeeded' ? (run.failed > 0 ? 'st-amb' : 'st-go') : run.status === 'failed' ? 'st-red' : 'st-off';
  return <span className={`st ${tone}`}>{t(`disc.sync.${run.status}` as Key)}</span>;
}

function AccountState({ a }: { a: FoundAccount }) {
  const t = useT();
  if (a.missing) return <span className="st st-off">{t('dacc.state.missing')}</span>;
  if (a.ignored) return <span className="st st-off">{t('dacc.state.ignored')}</span>;
  if (a.managed) return <span className="st st-go">{t('dacc.state.managed')}</span>;
  return <span className={`st ${a.privileged ? 'st-red' : 'st-amb'}`}>{t('dacc.state.unmanaged')}</span>;
}

/** The accounts found: filtered on the server, ignored in bulk. */
function Found({ org, editable, asset, setAsset }: { org: string; editable: boolean; asset: string; setAsset: (id: string) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const hosts = useAccountHosts(org);
  const [state, setState] = useState<FoundState | ''>('unmanaged');
  const [privileged, setPrivileged] = useState(false);
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useFoundAccounts(org, { asset, state, privileged, q });
  const list = useMemo(() => found.data?.pages.flatMap((p) => p.items) ?? [], [found.data]);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const { ignore } = useAccountActions(org);
  const picked = list.filter((a) => selected.has(a.id)).map((a) => a.id);
  const allChecked = list.length > 0 && picked.length === list.length;
  const filter = (f: () => void) => {
    f();
    setSelected(new Set());
  };
  const done = { onSuccess: () => { setSelected(new Set()); } };
  return (
    <>
      <div className="head">
        <h2>{t('dacc.found')}</h2>
        <span className="r actions">
          <select aria-label={t('disc.asset')} className="box" value={asset} onChange={(e) => { filter(() => { setAsset(e.target.value); }); }}>
            <option value="">{t('dacc.allHosts')}</option>
            {(hosts.data?.items ?? []).map((h) => (
              <option key={h.asset_id} value={h.asset_id}>
                {h.asset_name}
              </option>
            ))}
          </select>
          <select aria-label={t('disc.state')} className="box" value={state} onChange={(e) => { filter(() => { setState(e.target.value as FoundState | ''); }); }}>
            <option value="">{t('disc.allStates')}</option>
            {FOUND_STATES.map((s) => (
              <option key={s} value={s}>
                {t(`dacc.state.${s}` as Key)}
              </option>
            ))}
          </select>
          <label className="check">
            <input type="checkbox" checked={privileged} onChange={(e) => { filter(() => { setPrivileged(e.target.checked); }); }} />
            {t('dacc.privilegedOnly')}
          </label>
          <input className="box" type="search" aria-label={t('dacc.search')} placeholder={t('dacc.search')} maxLength={200} value={text} onChange={(e) => { filter(() => { setText(e.target.value); }); }} />
        </span>
      </div>
      {editable && picked.length > 0 && (
        <div className="pad actions">
          <span className="d">{t('disc.selected', { n: picked.length })}</span>
          <button className="btn" type="button" disabled={ignore.isPending} onClick={() => { ignore.mutate({ ids: picked, ignored: true }, done); }}>
            {t('disc.ignore')}
          </button>
          <button className="btn" type="button" disabled={ignore.isPending} onClick={() => { ignore.mutate({ ids: picked, ignored: false }, done); }}>
            {t('disc.unignore')}
          </button>
        </div>
      )}
      {ignore.isError && <ErrorLine error={ignore.error} />}
      {found.isError && <ErrorLine error={found.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              {editable && (
                <th>
                  <input type="checkbox" aria-label={t('disc.selectAll')} checked={allChecked}
                    onChange={() => { setSelected(allChecked ? new Set() : new Set(list.map((a) => a.id))); }} />
                </th>
              )}
              <th>{t('disc.state')}</th>
              <th>{t('disc.asset')}</th>
              <th>{t('dacc.user')}</th>
              <th>{t('dacc.uid')}</th>
              <th>{t('dacc.groups')}</th>
              <th>{t('dacc.shell')}</th>
              <th>{t('dacc.seen')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={editable ? 8 : 7} className="empty">
                  {found.isPending ? t('common.loading') : t('dacc.noAccounts')}
                </td>
              </tr>
            )}
            {list.map((a) => (
              <tr key={a.id} className={selected.has(a.id) ? 'sel' : undefined}>
                {editable && (
                  <td>
                    <input type="checkbox" aria-label={t('disc.select', { name: `${a.username}@${a.asset_name}` })} checked={selected.has(a.id)}
                      onChange={() => {
                        setSelected((s) => {
                          const n = new Set(s);
                          if (n.has(a.id)) n.delete(a.id);
                          else n.add(a.id);
                          return n;
                        });
                      }} />
                  </td>
                )}
                <td>
                  <AccountState a={a} />
                </td>
                <td>
                  <Link to={`/admin/assets/${a.asset_id}`}>{a.asset_name}</Link>
                </td>
                <td>
                  <b>{a.username}</b>
                  {a.privileged && <span className="tag">{t('dacc.privileged')}</span>}
                  {a.system && <span className="tag">{t('dacc.system')}</span>}
                </td>
                <td className="d">{a.uid}</td>
                <td className="d">{a.groups.join(', ')}</td>
                <td className="d">{a.login ? a.shell : <span className="f">{t('dacc.noLogin')}</span>}</td>
                <td className="d">{fmt.stamp(a.seen_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {found.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={found.isFetchingNextPage} onClick={() => void found.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

/** Account discovery: the jobs, the hosts they scanned, the accounts found, the runs. */
export function DiscoveryAccounts({ org, entitled, writer }: { org: string; entitled: boolean; writer: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const editable = writer && entitled;
  const jobs = useAccountJobs(org);
  const hosts = useAccountHosts(org);
  const runs = useAccountRuns(org);
  const { run, remove } = useAccountActions(org);
  const [editing, setEditing] = useState<{ org: string; id: string } | null>(null);
  const current = editing?.org === org ? editing : null;
  const [asset, setAsset] = useState('');
  const list = jobs.data?.items ?? [];
  const job = current && current.id !== 'new' ? list.find((j) => j.id === current.id) : undefined;
  const reason = (r: string | undefined) => (r ? r : '');

  return (
    <>
      <div className="head">
        <h2>{t('dacc.jobs')}</h2>
        {editable && current === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing({ org, id: 'new' }); }}>
              + {t('dacc.new')}
            </button>
          </span>
        )}
      </div>
      {editable && current && (current.id === 'new' || job) && (
        <div className="pn">
          <JobEditor key={`${org}:${current.id}`} org={org} job={job} onDone={() => { setEditing(null); }} />
        </div>
      )}
      {[jobs, run, remove].map((m, i) => (m.isError ? <ErrorLine key={i} error={m.error} /> : null))}
      {jobs.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('disc.name')}</th>
                <th>{t('dacc.scope')}</th>
                <th>{t('dacc.lastRun')}</th>
                <th>{t('disc.when')}</th>
                {editable && <th />}
              </tr>
            </thead>
            <tbody>
              {list.length === 0 && (
                <tr>
                  <td colSpan={editable ? 6 : 5} className="empty">
                    {t('dacc.noJobs')}
                  </td>
                </tr>
              )}
              {list.map((j) => {
                const busy = j.last_run?.status === 'running';
                return (
                  <tr key={j.id}>
                    <td>
                      <StatusLabel status={j.status} />
                    </td>
                    <td>
                      {j.name}
                      <div className="f">{j.owner.name}</div>
                    </td>
                    <td className="d">
                      {j.all_assets ? t('dacc.allAssets') : t('dacc.scopeCounts', { nodes: j.node_ids.length, assets: j.asset_ids.length })}
                    </td>
                    <td className="d">
                      {j.last_run ? (
                        <>
                          <RunStatus run={j.last_run} /> {fmt.stamp(j.last_run.started_at)} ·{' '}
                          {t('dacc.runCounts', { scanned: j.last_run.scanned, hosts: j.last_run.hosts, failed: j.last_run.failed, added: j.last_run.added })}
                          {j.last_run.error && <span className="bad"> {j.last_run.error}</span>}
                        </>
                      ) : (
                        t('dacc.neverRun')
                      )}
                    </td>
                    <td className="d">{j.interval_minutes > 0 ? t('dacc.everyHours', { n: j.interval_minutes / 60 }) : t('disc.onDemand')}</td>
                    {editable && (
                      <td className="actions">
                        <button className="btn pri" type="button" disabled={run.isPending || busy || j.status !== 'active'} onClick={() => { run.mutate(j.id); }}>
                          {busy ? t('dacc.running') : t('dacc.runNow')}
                        </button>
                        <button className="btn" type="button" onClick={() => { setEditing({ org, id: j.id }); }}>
                          {t('common.edit')}
                        </button>
                        <button className="btn kill" type="button" disabled={remove.isPending} onClick={() => { remove.mutate(j.id); }}>
                          {t('common.delete')}
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="head">
        <h2>{t('dacc.hosts')}</h2>
      </div>
      <div className="wrap">
        {hosts.isError && <ErrorLine error={hosts.error} />}
        <table>
          <thead>
            <tr>
              <th>{t('disc.state')}</th>
              <th>{t('disc.asset')}</th>
              <th>{t('dacc.via')}</th>
              <th>{t('dacc.counts')}</th>
              <th>{t('dacc.scannedAt')}</th>
            </tr>
          </thead>
          <tbody>
            {(hosts.data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  {hosts.isPending ? t('common.loading') : t('dacc.noHosts')}
                </td>
              </tr>
            )}
            {(hosts.data?.items ?? []).map((h) => (
              <tr key={h.asset_id} className={`row${asset === h.asset_id ? ' sel' : ''}`} onClick={() => { setAsset(asset === h.asset_id ? '' : h.asset_id); }}>
                <td>
                  <RunStatus run={{ status: h.status, failed: 0 }} />
                </td>
                <td>{h.asset_name}</td>
                <td className="d">{h.username}</td>
                <td className="d">
                  {h.status === 'failed' ? (
                    <span className="bad">{reason(h.reason)}</span>
                  ) : (
                    t('dacc.hostCounts', { accounts: h.accounts, unmanaged: h.unmanaged, privileged: h.privileged })
                  )}
                </td>
                <td className="d">{fmt.stamp(h.scanned_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Found org={org} editable={editable} asset={asset} setAsset={setAsset} />

      <div className="head">
        <h2>{t('dacc.runs')}</h2>
      </div>
      <div className="wrap">
        {runs.isError && <ErrorLine error={runs.error} />}
        <table>
          <thead>
            <tr>
              <th>{t('disc.syncAt')}</th>
              <th>{t('disc.state')}</th>
              <th>{t('dacc.job')}</th>
              <th>{t('disc.counts')}</th>
              <th>{t('disc.error')}</th>
            </tr>
          </thead>
          <tbody>
            {(runs.data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  {t('dacc.noRuns')}
                </td>
              </tr>
            )}
            {(runs.data?.items ?? []).map((r) => (
              <tr key={r.id}>
                <td className="d">
                  {fmt.stamp(r.started_at)} · {t(r.trigger === 'manual' ? 'disc.manual' : 'disc.scheduled')}
                </td>
                <td>
                  <RunStatus run={r} />
                </td>
                <td>{r.job_name}</td>
                <td className="d">{t('dacc.runCounts', { scanned: r.scanned, hosts: r.hosts, failed: r.failed, added: r.added })}</td>
                <td className="d">{r.error ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
