// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useSearchParams } from 'react-router';
import type { Key } from '../lib/messages';
import { ErrorLine, Loading } from '../components/ui';
import { checkpointKeysFile, useAuditIntegrity } from '../lib/audit';
import { useEventWords } from '../lib/auditText';
import { dayStart } from '../lib/dates';
import { useDateFormat, useT } from '../lib/i18n';
import { AUDIT_CATEGORIES, type AuditCategory, type AuditFilter, useAuditEvents } from '../lib/inventory';
import { useSession } from '../lib/session';

interface Filters {
  category?: AuditCategory | undefined;
  outcome?: 'success' | 'failure' | undefined;
  actor?: { id: string; label: string } | undefined;
  from: string;
  until: string;
}

const noFilters: Filters = { from: '', until: '' };

/** Hands a text to the browser as a file to save. */
function saveText(text: string, name: string) {
  if (typeof URL.createObjectURL !== 'function') return;
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => { URL.revokeObjectURL(url); }, 10_000);
}

const TONE = { ok: 'st-go', stale: 'st-amb', unsigned: 'st-amb', broken: 'st-red' } as const;

/** On request, verifies the chain and its signed checkpoints (ADR-0054). */
function Integrity({ orgId }: { orgId: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const check = useAuditIntegrity(orgId);
  const [keysError, setKeysError] = useState<unknown>(null);
  const r = check.data;
  const download = () => {
    setKeysError(null);
    checkpointKeysFile().then((text) => { saveText(text, 'bastionos-audit-keys.json'); }, setKeysError);
  };
  return (
    <div className="filter" role="group" aria-label={t('audit.integrity')}>
      <button type="button" className="btn" disabled={check.isPending || !orgId} onClick={() => { check.mutate(); }}>
        {check.isPending ? t('audit.integrity.running') : t('audit.integrity.check')}
      </button>
      {r && (
        <span role="status">
          <span className={`st ${TONE[r.status]}`}>{t(`audit.integrity.${r.status}`)}</span>{' '}
          <span className="d">
            {t('audit.integrity.events', { n: r.events })}
            {r.first_seq != null && ` · ${t('audit.integrity.retained', { seq: r.first_seq })}`}
            {r.last_checkpoint && ` · ${t('audit.integrity.signed', { seq: r.last_checkpoint.seq, at: fmt.dateTime(r.last_checkpoint.signed_at) })}`}
            {r.unsigned > 0 && r.status !== 'unsigned' && ` · ${t('audit.integrity.unsignedCount', { n: r.unsigned })}`}
          </span>
          {r.detail && <span className="d"> · {r.detail}</span>}
        </span>
      )}
      {check.isError && <ErrorLine error={check.error} />}
      <button type="button" className="link" onClick={download}>{t('audit.integrity.keys')}</button>
      {keysError !== null && <ErrorLine error={keysError} />}
    </div>
  );
}

/** The journal by kind, in the audit space's menu: its title, and its kind fixed. */
const KIND_TITLES: Partial<Record<AuditCategory, Key>> = {
  auth: 'cls.auditLogins',
  admin: 'cls.auditChanges',
  access: 'cls.auditAccess',
  transfer: 'cls.auditTransfers',
};

export function AuditPage({ kind }: { kind?: AuditCategory }) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const [params] = useSearchParams();
  // The clean state of this page: its kind, nothing else.
  const [base] = useState<Filters>(() => (kind ? { ...noFilters, category: kind } : noFilters));
  // A link may carry an actor (?actor=…&who=…) and an outcome, from the audit dashboard.
  const [filters, applyFilters] = useState<Filters>(() => {
    const actor = params.get('actor');
    const outcome = params.get('outcome');
    const cat = params.get('category') as AuditCategory | null;
    if (!actor && outcome !== 'success' && outcome !== 'failure' && !cat) return base;
    return {
      ...base,
      ...(!kind && cat && AUDIT_CATEGORIES.includes(cat) ? { category: cat } : {}),
      ...(actor ? { actor: { id: actor, label: params.get('who') ?? actor } } : {}),
      ...(outcome === 'success' || outcome === 'failure' ? { outcome } : {}),
    };
  });
  const [pager, setPager] = useState<{ org: string; filters: Filters; cursors: string[] }>({ org: '', filters: noFilters, cursors: [] });
  // The pager restarts whenever the organization or a filter changes.
  const cursors = pager.org === orgId && pager.filters === filters ? pager.cursors : [];
  const filter: AuditFilter = {
    category: filters.category,
    outcome: filters.outcome,
    actor: filters.actor?.id,
    from: dayStart(filters.from),
    until: dayStart(filters.until, 1),
  };
  const events = useAuditEvents(orgId, 50, cursors.at(-1), true, filter);
  const words = useEventWords();
  const filtered = filters !== base;
  const turn = (c: string[]) => { setPager({ org: orgId, filters, cursors: c }); };
  // A filter change always restarts from the first page, even back to a set
  // of filters whose pages were turned before.
  const setFilters = (f: Filters) => {
    applyFilters(f);
    setPager({ org: orgId, filters: f, cursors: [] });
  };
  // While the previous query's page stands in for the new one, its cursor
  // belongs to other filters: no paging until the answer arrives.
  const settled = !events.isPlaceholderData;
  const next = settled ? events.data?.next_cursor : undefined;
  return (
    <>
      <div className="head">
        <h1>{kind && KIND_TITLES[kind] ? t(KIND_TITLES[kind]) : t('audit.title')}</h1>
        {!kind && <span className="d">{t('audit.subtitle')}</span>}
      </div>
      {!kind && <Integrity key={orgId} orgId={orgId} />}
      <div className="filter">
        {!kind && <span className="tabs" role="group" aria-label={t('audit.category')}>
          {[undefined, ...AUDIT_CATEGORIES].map((c) => (
            <button
              key={c ?? 'all'}
              type="button"
              className={`tab${c === filters.category ? ' on' : ''}`}
              aria-pressed={c === filters.category}
              onClick={() => { setFilters({ ...filters, category: c }); }}
            >
              {t(c ? `audit.cat.${c}` : 'audit.cat.all')}
            </button>
          ))}
        </span>}
        <label>
          <span className="sr-only">{t('audit.outcome')}</span>
          <select
            className="box"
            value={filters.outcome ?? ''}
            onChange={(e) => { setFilters({ ...filters, outcome: (e.target.value || undefined) as Filters['outcome'] }); }}
          >
            <option value="">{t('audit.anyOutcome')}</option>
            <option value="success">{t('audit.success')}</option>
            <option value="failure">{t('audit.failure')}</option>
          </select>
        </label>
        {/* The two dates go to a new line together, never one without the other. */}
        <span className="range">
          <label>
            <span className="d">{t('audit.from')}</span>
            <input type="date" className="box" value={filters.from} max={filters.until || undefined} onChange={(e) => { setFilters({ ...filters, from: e.target.value }); }} />
          </label>
          <label>
            <span className="d">{t('audit.until')}</span>
            <input type="date" className="box" value={filters.until} min={filters.from || undefined} onChange={(e) => { setFilters({ ...filters, until: e.target.value }); }} />
          </label>
        </span>
        {filters.actor && (
          <button type="button" className="tag" title={t('audit.clearActor')} onClick={() => { setFilters({ ...filters, actor: undefined }); }}>
            {t('audit.byActor', { actor: filters.actor.label })} ×
          </button>
        )}
        {filtered && (
          <button type="button" className="btn" onClick={() => { setFilters(base); }}>
            {t('audit.reset')}
          </button>
        )}
      </div>
      {events.isError && <ErrorLine error={events.error} />}
      {events.isPending ? (
        <Loading />
      ) : events.data?.items.length === 0 ? (
        <p className="d pad">{filtered ? t('audit.noMatch') : t('audit.none')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th className="num">#</th>
                <th>{t('audit.time')}</th>
                <th>{t('audit.event')}</th>
                <th>{t('audit.actor')}</th>
                <th>{t('audit.detail')}</th>
                <th>{t('audit.hash')}</th>
              </tr>
            </thead>
            <tbody>
              {events.data?.items.map((ev) => {
                const e = ev.envelope;
                const d = words(ev);
                return (
                  <tr key={e.id}>
                    <td className="num d">{e.chain.seq}</td>
                    <td className="d">{fmt.dateTime(e.time)}</td>
                    <td>
                      <span className={d.tone || undefined} title={d.schema}>{d.what}</span>
                    </td>
                    <td>
                      {e.actor.id ? (
                        <button
                          type="button"
                          className="link"
                          title={t('audit.filterActor')}
                          onClick={() => { const id = e.actor.id ?? ''; setFilters({ ...filters, actor: { id, label: e.actor.display ?? id } }); }}
                        >
                          {e.actor.display ?? e.actor.id}
                        </button>
                      ) : (
                        (e.actor.display ?? e.actor.type)
                      )}
                    </td>
                    <td className="audit-detail" title={d.detail}>{d.detail}</td>
                    <td className="f" title={ev.hash}>
                      {ev.hash.slice(7, 19)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="keys">
        <span>{t('audit.chain')}</span>
        <span className="r">
          {t('keys.page', { n: cursors.length + 1 })}
          <button type="button" className="btn" disabled={!settled || cursors.length === 0} onClick={() => { turn(cursors.slice(0, -1)); }}>
            [ {t('keys.prev')}
          </button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) turn([...cursors, next]); }}>
            {t('keys.next')} ]
          </button>
        </span>
      </div>
    </>
  );
}
