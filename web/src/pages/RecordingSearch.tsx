// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { ScopeNote } from '../components/ScopeNote';
import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { dayStart } from '../lib/dates';
import { useDebounced } from '../lib/debounce';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import { useKeys } from '../lib/keys';
import {
  highlight,
  MIN_QUERY,
  offsetClock,
  queryLength,
  useRecordingSearch,
  type RecordingSearchHit,
  type RecordingSearchSession,
} from '../lib/recordingSearch';
import { useSession } from '../lib/session';

/*
 * Search in session recordings (ADR-0122): every session whose terminal
 * displayed a text, or whose commands hold it, with each hit and a link
 * that opens the replay at that moment. The filters live in the address,
 * so a search can be bookmarked or sent to a colleague. Every search is
 * audited: nothing is asked before the text has three characters.
 */

interface Filters {
  q: string;
  user: string;
  asset: string;
  protocol: string;
  /** Days, `yyyy-mm-dd`, both included. */
  from: string;
  until: string;
}

const NONE: Filters = { q: '', user: '', asset: '', protocol: '', from: '', until: '' };
const PROTOCOLS = ['ssh', 'telnet', 'postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'];
const DAY = /^\d{4}-\d{2}-\d{2}$/;

function fromAddress(p: URLSearchParams): Filters {
  const day = (k: string) => (DAY.test(p.get(k) ?? '') ? (p.get(k) ?? '') : '');
  return {
    q: p.get('q') ?? '',
    user: p.get('user') ?? '',
    asset: p.get('asset') ?? '',
    protocol: PROTOCOLS.includes(p.get('protocol') ?? '') ? (p.get('protocol') ?? '') : '',
    from: day('from'),
    until: day('until'),
  };
}

function toAddress(f: Filters): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(f) as [string, string][]) if (v !== '') out[k] = v;
  return out;
}

function Hit({ s, h, q }: { s: RecordingSearchSession; h: RecordingSearchHit; q: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const base = `/admin/sessions/${s.connection_id}`;
  return (
    <li className="rs-hit">
      <span className="rs-at d" title={fmt.stamp(h.at)}>
        {h.offset_ms === undefined ? fmt.time(h.at) : offsetClock(h.offset_ms)}
      </span>
      <span className={`tag rs-kind-${h.kind}`}>{t(h.kind === 'output' ? 'rs.kind.output' : 'rs.kind.command')}</span>
      <span className="d">#{h.channel}</span>
      <code className="rs-text">
        {highlight(h.text, q).map((p, i) =>
          // Parts are positions in the line: the index is their identity.
          p.hit ? <mark key={i}>{p.text}</mark> : <span key={i}>{p.text}</span>,
        )}
      </code>
      <span className="r">
        {h.offset_ms === undefined ? (
          <Link to={`${base}/commands`}>{t('rs.openCommands')}</Link>
        ) : (
          <Link to={`${base}/recordings?channel=${String(h.channel)}&at=${(h.offset_ms / 1000).toFixed(3)}`}>{t('rs.replayHere')}</Link>
        )}
      </span>
    </li>
  );
}

export function RecordingSearchPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const [params, setParams] = useSearchParams();
  const [draft, setDraft] = useState<Filters>(() => fromAddress(params));
  // Each search is audited: it waits for typing to pause a little longer
  // than the command history does.
  const typed = useDebounced(draft, 500);
  const trimmed: Filters = {
    ...draft,
    q: typed.q.trim(),
    user: typed.user.trim(),
    asset: typed.asset.trim(),
  };
  const key = JSON.stringify(trimmed);
  useEffect(() => {
    setParams(toAddress(JSON.parse(key) as Filters), { replace: true });
  }, [key, setParams]);

  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const scope = `${orgId} ${key}`;
  const cursors = pager.key === scope ? pager.cursors : [];
  const turn = (c: string[]) => { setPager({ key: scope, cursors: c }); };

  const short = queryLength(trimmed.q) < MIN_QUERY;
  const page = useRecordingSearch(
    orgId,
    { q: trimmed.q, user: trimmed.user, asset: trimmed.asset, protocol: trimmed.protocol, from: dayStart(trimmed.from), until: dayStart(trimmed.until, 1) },
    cursors.at(-1),
    20,
  );
  const settled = !page.isPlaceholderData;
  const next = settled ? page.data?.next_cursor : undefined;
  const items = short ? [] : (page.data?.items ?? []);
  const off = page.error instanceof ApiError && page.error.code === 'RECORDING_SEARCH_OFF';
  const set = (up: Partial<Filters>) => { setDraft((d) => ({ ...d, ...up })); };
  const filtered = JSON.stringify({ ...trimmed, q: '' }) !== JSON.stringify(NONE);

  const search = useRef<HTMLInputElement>(null);
  useKeys({
    '/': () => search.current?.focus(),
    '[': () => { if (settled && cursors.length > 0) turn(cursors.slice(0, -1)); },
    ']': () => { if (next) turn([...cursors, next]); },
  });

  const total = page.data && !short ? t(page.data.total_exact ? 'rs.total' : 'rs.totalMore', { n: fmt.number(page.data.total) }) : '';

  return (
    <>
      <div className="head">
        <h1>{t('rs.title')}</h1>
        <span className="d">{t('rs.subtitle')}</span>
      </div>
      <ScopeNote />
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          ref={search}
          type="search"
          value={draft.q}
          onChange={(e) => { set({ q: e.target.value }); }}
          placeholder={t('rs.search')}
          aria-label={t('rs.search')}
          maxLength={200}
          autoFocus
        />
      </div>
      <div className="filter hist-fields">
        {(['user', 'asset'] as const).map((k) => (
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
          <button type="button" className="btn" onClick={() => { setDraft({ ...NONE, q: draft.q }); }}>
            {t('audit.reset')}
          </button>
        )}
      </div>
      {off ? (
        <p className="callout pad" role="status">{t('rs.off')}</p>
      ) : (
        page.isError && !short && <ErrorLine error={page.error} />
      )}
      {!short && page.data && page.data.pending > 0 && (
        <p className="d pad" role="status">{t('rs.pending', { n: fmt.number(page.data.pending) })}</p>
      )}
      {short ? (
        <p className="d pad">{t('rs.hint', { n: MIN_QUERY })}</p>
      ) : page.isPending ? (
        <Loading />
      ) : items.length === 0 ? (
        !off && !page.isError && <p className="d pad">{t('rs.none')}</p>
      ) : (
        <ol className="rs-sessions">
          {items.map((s) => (
            <li key={s.connection_id} className="rs-session">
              <div className="rs-head">
                <strong>{s.user_display_name || s.username}</strong>
                <span className="d">{s.username}</span>
                <span>
                  {s.account_username}@{s.asset_name}
                </span>
                <span className="f">{s.protocol}</span>
                <span className="d">{fmt.dateTime(s.started_at ?? s.authorized_at)}</span>
                <span className="r">
                  <span className="tag">{t('rs.hits', { n: fmt.number(s.hits) })}</span>{' '}
                  <Link to={`/admin/sessions/${s.connection_id}/commands`}>{t('hist.openSession')}</Link>
                </span>
              </div>
              <ul className="rs-hits">
                {s.items.map((h, i) => (
                  // Hits have no identity of their own: their place in the session is it.
                  <Hit key={i} s={s} h={h} q={trimmed.q} />
                ))}
              </ul>
              {s.hits > s.items.length && <p className="f">{t('rs.moreHits', { n: fmt.number(s.hits - s.items.length) })}</p>}
            </li>
          ))}
        </ol>
      )}
      <div className="hist-foot">
        <span role="status">{total}</span>
        <span className="r">
          <span className="d">{t('keys.page', { n: cursors.length + 1 })}</span>
          <button type="button" className="btn" aria-label={t('keys.prev')} disabled={!settled || cursors.length === 0} onClick={() => { turn(cursors.slice(0, -1)); }}>‹</button>
          <button type="button" className="btn" aria-label={t('keys.next')} disabled={!next} onClick={() => { if (next) turn([...cursors, next]); }}>›</button>
        </span>
      </div>
      <div className="keys">
        <span><kbd>/</kbd>{t('hist.keySearch')}</span>
        <span><kbd>[</kbd><kbd>]</kbd>{t('keys.page', { n: cursors.length + 1 })}</span>
        <span className="r">{t('rs.audited')}</span>
      </div>
    </>
  );
}
