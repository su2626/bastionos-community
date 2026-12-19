// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { ScopeNote } from '../components/ScopeNote';
import { Fragment, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import {
  decisionOf,
  exportCommandHistory,
  useCommandHistory,
  type CommandDecision,
  type CommandHistoryFilter,
  type CommandRecord,
} from '../lib/commands';
import { dayStart } from '../lib/dates';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { useKeys } from '../lib/keys';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

/*
 * The command history of the organization (EP-AUD-02): who ran what, where
 * and when, across every connection. Everything is narrowed and paged by the
 * server; the filters live in the address, so a search can be bookmarked or
 * sent to a colleague.
 */

interface Filters {
  q: string;
  user: string;
  asset: string;
  account: string;
  protocol: string;
  decision: CommandDecision | '';
  /** One broadcast of the web terminal (ADR-0148), '' for any. */
  broadcast: string;
  /** Days, `yyyy-mm-dd`, both included. */
  from: string;
  until: string;
  order: 'desc' | 'asc';
}

const NONE: Filters = { q: '', user: '', asset: '', account: '', protocol: '', decision: '', broadcast: '', from: '', until: '', order: 'desc' };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TEXT = ['q', 'user', 'asset', 'account'] as const;
const DECISIONS = ['', 'accepted', 'denied', 'alert'] as const;
const PROTOCOLS = ['ssh', 'telnet', 'postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'];
const SIZES = [25, 50, 100, 200];
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const SOURCE: Record<CommandRecord['source'], Key> = { exec: 'cmd.src.exec', terminal: 'cmd.src.terminal', sql: 'cmd.src.sql', redis: 'cmd.src.redis', mongodb: 'cmd.src.mongodb', kubernetes: 'cmd.src.kubernetes' };
const TONE: Record<CommandDecision, string> = { accepted: 'st-go', denied: 'st-red', alert: 'st-amb' };

function fromAddress(p: URLSearchParams): Filters {
  const decision = p.get('decision') ?? '';
  const day = (k: string) => (DAY.test(p.get(k) ?? '') ? (p.get(k) ?? '') : '');
  return {
    q: p.get('q') ?? '',
    user: p.get('user') ?? '',
    asset: p.get('asset') ?? '',
    account: p.get('account') ?? '',
    protocol: PROTOCOLS.includes(p.get('protocol') ?? '') ? (p.get('protocol') ?? '') : '',
    decision: decision === 'accepted' || decision === 'denied' || decision === 'alert' ? decision : '',
    broadcast: UUID.test(p.get('broadcast') ?? '') ? (p.get('broadcast') ?? '') : '',
    from: day('from'),
    until: day('until'),
    order: p.get('order') === 'asc' ? 'asc' : 'desc',
  };
}

function toAddress(f: Filters): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(f)) if (v !== '' && !(k === 'order' && v === 'desc')) out[k] = String(v);
  return out;
}

function Details({ c }: { c: CommandRecord }) {
  const t = useT();
  const fmt = useDateFormat();
  const base = `/admin/sessions/${c.connection_id}`;
  return (
    <dl className="hist-more">
      <dt>{t('cmd.command')}</dt>
      <dd><code>{c.command}</code></dd>
      <dt>{t('hist.policy')}</dt>
      <dd>
        {c.policy ? (
          <>
            {c.policy.name} <span className="d">v{c.policy.version} · {t(`cmd.policy.${c.policy.action}`)}</span>
            {c.policy.action === 'review' && <span className="d"> · {t(`cmd.review.${c.review_status ?? 'pending'}`)}</span>}
          </>
        ) : (
          <span className="d">{t('hist.noPolicy')}</span>
        )}
      </dd>
      <dt>{t('cmd.source')}</dt>
      <dd>
        {t(SOURCE[c.source])} <span className="d">· {t('hist.channel')} #{c.channel}</span>
      </dd>
      {c.source === 'exec' && decisionOf(c) !== 'denied' && (
        <>
          <dt>{t('cmd.exit')}</dt>
          <dd>
            {c.exit_status === undefined ? (
              <span className="d">{t('hist.exitNone')}</span>
            ) : (
              <>
                <span className={c.exit_status === 0 ? 'go' : 'bad'}>{c.exit_status}</span>
                {c.ended_at && <span className="d"> · {fmt.stamp(c.ended_at)}</span>}
              </>
            )}
          </dd>
        </>
      )}
      <dt>{t('hist.user')}</dt>
      <dd>
        {c.user_display_name || c.username} <span className="d">{c.username}</span>
        {c.typed_by && <span className="tag"> {t('hist.typedBy', { names: c.typed_by.map((x) => x.username || x.id).join(', ') })}</span>}
      </dd>
      <dt>{t('hist.asset')}</dt>
      <dd>
        <Link to={`/admin/assets/${c.asset_id}`}>{c.asset_name}</Link> <span className="d">{c.asset_address} · {c.account_username} · {c.protocol}</span>
      </dd>
      <dt>{t('hist.session')}</dt>
      <dd>
        <span className="d">{c.connection_id}</span> <Link to={`${base}/commands`}>{t('hist.openSession')}</Link>
        {(c.protocol === 'ssh' || c.protocol === 'telnet') && (
          <>
            {' · '}
            <Link to={`${base}/recordings`}>{t('hist.openRecording')}</Link>
          </>
        )}
      </dd>
    </dl>
  );
}

export function CommandHistoryPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const [params, setParams] = useSearchParams();
  // What the fields show; the search follows once typing pauses.
  const [draft, setDraft] = useState<Filters>(() => fromAddress(params));
  const typed = useDebounced(draft, 300);
  const settledText = TEXT.every((k) => typed[k] === draft[k]);
  // Clicks apply at once; only text waits for the pause.
  const applied: Filters = settledText ? draft : { ...draft, q: typed.q, user: typed.user, asset: typed.asset, account: typed.account };
  const trimmed = { ...applied, q: applied.q.trim(), user: applied.user.trim(), asset: applied.asset.trim(), account: applied.account.trim() };
  const key = JSON.stringify(trimmed);
  useEffect(() => {
    setParams(toAddress(JSON.parse(key) as Filters), { replace: true });
  }, [key, setParams]);

  const [size, setSize] = useState(50);
  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const scope = `${orgId} ${String(size)} ${key}`;
  // The pages restart whenever the organization, the page size or a filter changes.
  const cursors = pager.key === scope ? pager.cursors : [];
  const turn = (c: string[]) => { setPager({ key: scope, cursors: c }); };

  const filter: CommandHistoryFilter = {
    q: trimmed.q,
    user: trimmed.user,
    asset: trimmed.asset,
    account: trimmed.account,
    protocol: trimmed.protocol,
    decision: trimmed.decision,
    broadcast: trimmed.broadcast || undefined,
    from: dayStart(trimmed.from),
    until: dayStart(trimmed.until, 1),
    order: trimmed.order,
  };
  const page = useCommandHistory(orgId, filter, cursors.at(-1), size);
  const items = page.data?.items ?? [];
  // While the previous search's page stands in for the new one, its cursor
  // belongs to other filters: no paging until the answer arrives.
  const settled = !page.isPlaceholderData;
  const next = settled ? page.data?.next_cursor : undefined;
  const filtered = key !== JSON.stringify(NONE) && key !== JSON.stringify({ ...NONE, order: 'asc' });

  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const toggle = (id: string) => {
    setOpen((o) => {
      const n = new Set(o);
      if (!n.delete(id)) n.add(id);
      return n;
    });
  };
  const set = (up: Partial<Filters>) => { setDraft((d) => ({ ...d, ...up })); };

  const [exporting, setExporting] = useState<{ busy: boolean; truncated?: boolean; error?: unknown }>({ busy: false });
  const download = () => {
    setExporting({ busy: true });
    exportCommandHistory(orgId, filter).then(
      (r) => { setExporting({ busy: false, truncated: r.truncated }); },
      (error: unknown) => { setExporting({ busy: false, error }); },
    );
  };

  const search = useRef<HTMLInputElement>(null);
  useKeys({
    '/': () => search.current?.focus(),
    '[': () => { if (settled && cursors.length > 0) turn(cursors.slice(0, -1)); },
    ']': () => { if (next) turn([...cursors, next]); },
  });

  const only = (k: 'user' | 'asset' | 'account', value: string, label = value) => (
    <button type="button" className="link" title={t('hist.only', { value })} onClick={() => { set({ [k]: value }); }}>
      {label}
    </button>
  );
  const total = page.data ? t(page.data.total_exact ? 'hist.total' : 'hist.totalMore', { n: fmt.number(page.data.total) }) : '';

  return (
    <>
      <div className="head">
        <h1>{t('hist.title')}</h1>
        <span className="d">{t('hist.subtitle')}</span>
        <span className="r actions">
          <button type="button" className="btn" onClick={() => { void page.refetch(); }}>{t('hist.refresh')}</button>
          <button type="button" className="btn" disabled={exporting.busy || !page.data || page.data.total === 0} onClick={download}>
            {t(exporting.busy ? 'hist.exporting' : 'hist.export')}
          </button>
        </span>
      </div>
      <ScopeNote />
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          ref={search}
          type="search"
          value={draft.q}
          onChange={(e) => { set({ q: e.target.value }); }}
          placeholder={t('hist.search')}
          aria-label={t('hist.search')}
          maxLength={200}
        />
        {draft.broadcast && (
          <span className="tag cast-tag on">
            {t('hist.broadcast')} {draft.broadcast.slice(-8)}
            <button type="button" className="x" aria-label={t('common.close')} onClick={() => { set({ broadcast: '' }); }}>
              ×
            </button>
          </span>
        )}
        <span className="tabs" role="group" aria-label={t('hist.decision')}>
          {DECISIONS.map((d) => (
            <button key={d || 'all'} type="button" className={`tab${d === draft.decision ? ' on' : ''}`} aria-pressed={d === draft.decision} onClick={() => { set({ decision: d }); }}>
              {t(d ? `hist.${d}` : 'hist.all')}
            </button>
          ))}
        </span>
      </div>
      <div className="filter hist-fields">
        {(['user', 'asset', 'account'] as const).map((k) => (
          <label key={k}>
            <span className="d">{t(`hist.${k}`)}</span>
            <input type="search" value={draft[k]} onChange={(e) => { set({ [k]: e.target.value }); }} placeholder={t(`hist.${k}Hint`)} maxLength={200} />
          </label>
        ))}
        <label>
          <span className="sr-only">{t('hist.protocol')}</span>
          <select className="box" value={draft.protocol} onChange={(e) => { set({ protocol: e.target.value }); }}>
            <option value="">{t('hist.anyProtocol')}</option>
            {PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </label>
        <label>
          <span className="d">{t('audit.from')}</span>
          <input type="date" className="box" value={draft.from} max={draft.until || undefined} onChange={(e) => { set({ from: e.target.value }); }} />
        </label>
        <label>
          <span className="d">{t('audit.until')}</span>
          <input type="date" className="box" value={draft.until} min={draft.from || undefined} onChange={(e) => { set({ until: e.target.value }); }} />
        </label>
        {filtered && (
          <button type="button" className="btn" onClick={() => { setDraft({ ...NONE, order: draft.order }); }}>
            {t('audit.reset')}
          </button>
        )}
      </div>
      {page.isError && <ErrorLine error={page.error} />}
      {exporting.error !== undefined && <ErrorLine error={exporting.error} />}
      {exporting.truncated && <p className="d pad" role="status">{t('hist.exportTruncated')}</p>}
      {page.isPending ? (
        <Loading />
      ) : items.length === 0 ? (
        <p className="d pad">{filtered ? t('hist.noMatch') : t('hist.none')}</p>
      ) : (
        <div className="wrap">
          <table className="hist">
            <thead>
              <tr>
                <th aria-label={t('hist.details')} />
                <th aria-sort={draft.order === 'asc' ? 'ascending' : 'descending'}>
                  <button
                    type="button"
                    className="hist-sort"
                    title={t(draft.order === 'asc' ? 'hist.sortOldest' : 'hist.sortNewest')}
                    onClick={() => { set({ order: draft.order === 'asc' ? 'desc' : 'asc' }); }}
                  >
                    {t('hist.date')} <span aria-hidden="true">{draft.order === 'asc' ? '↑' : '↓'}</span>
                  </button>
                </th>
                <th>{t('cmd.command')}</th>
                <th>{t('hist.decision')}</th>
                <th>{t('hist.user')}</th>
                <th>{t('hist.asset')}</th>
                <th>{t('hist.account')}</th>
                <th>{t('hist.session')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => {
                const d = decisionOf(c);
                const shown = open.has(c.id);
                return (
                  <Fragment key={c.id}>
                    <tr className={shown ? 'hist-open' : undefined}>
                      <td className="hist-x">
                        <button type="button" aria-expanded={shown} aria-label={t('hist.details')} onClick={() => { toggle(c.id); }}>
                          {shown ? '▾' : '▸'}
                        </button>
                      </td>
                      <td className="d">{fmt.stamp(c.started_at)}</td>
                      <td className="hist-cmd">
                        <code title={c.command}>{c.command}</code>
                        {c.redacted && <span className="tag" title={t('cmd.redactedHint')}>{t('cmd.redacted')}</span>}
                        {c.truncated && <span className="tag">{t('cmd.truncated')}</span>}
                        {c.broadcast && (
                          <button type="button" className="tag cast-tag" title={t('hist.broadcastHint')} onClick={() => { set({ broadcast: c.broadcast ?? '' }); }}>
                            {t('hist.broadcast')}
                          </button>
                        )}
                      </td>
                      <td>
                        <span className={`st ${TONE[d]}`} title={c.policy ? t('cmd.policyHint', { name: c.policy.name, version: c.policy.version }) : undefined}>
                          {t(`hist.one.${d}`)}
                        </span>
                      </td>
                      <td>
                        {only('user', c.username, c.user_display_name || c.username)}
                        {c.typed_by && <span className="tag"> + {c.typed_by.map((x) => x.username || '?').join(', ')}</span>}
                      </td>
                      <td>
                        {only('asset', c.asset_name)} <span className="d">{c.asset_address}</span>
                      </td>
                      <td>
                        {only('account', c.account_username)} <span className="f">{c.protocol}</span>
                      </td>
                      <td>
                        <Link to={`/admin/sessions/${c.connection_id}/commands`} title={c.connection_id}>{c.connection_id.slice(-8)}</Link>
                      </td>
                    </tr>
                    {shown && (
                      <tr className="hist-detail">
                        <td />
                        <td colSpan={7}><Details c={c} /></td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="hist-foot">
        <span role="status">{total}</span>
        <span className="r">
          <label>
            <select className="box" value={size} aria-label={t('hist.perPage')} onChange={(e) => { setSize(Number(e.target.value)); }}>
              {SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>{' '}
            <span className="d">{t('hist.perPage')}</span>
          </label>
          <span className="d">{t('keys.page', { n: cursors.length + 1 })}</span>
          <button type="button" className="btn" aria-label={t('keys.prev')} disabled={!settled || cursors.length === 0} onClick={() => { turn(cursors.slice(0, -1)); }}>‹</button>
          <button type="button" className="btn" aria-label={t('keys.next')} disabled={!next} onClick={() => { if (next) turn([...cursors, next]); }}>›</button>
        </span>
      </div>
      <div className="keys">
        <span><kbd>/</kbd>{t('hist.keySearch')}</span>
        <span><kbd>[</kbd><kbd>]</kbd>{t('keys.page', { n: cursors.length + 1 })}</span>
        <span className="r">{t('cmd.note')}</span>
      </div>
    </>
  );
}
