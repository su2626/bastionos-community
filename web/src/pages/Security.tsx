// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { ErrorLine, Gauge, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import {
  RULES,
  SEVERITIES,
  subjectOf,
  useFindings,
  useSecurity,
  useSecuritySummary,
  useSetFindingStatus,
  type Finding,
  type FindingQuery,
  type FindingStatus,
} from '../lib/security';
import { useSession } from '../lib/session';

/*
 * Security Intelligence (premium ADR-0008): what looks wrong in the
 * organization's sign-ins, access decisions and accounts. A finding is
 * open until someone acknowledges or resolves it; account risks resolve on
 * their own when they clear. The page alerts; blocking stays with the
 * policies, the sign-in limits and panic mode.
 */

function SeverityTag({ f }: { f: Finding }) {
  const t = useT();
  const tone = f.status === 'resolved' ? '' : f.severity === 'high' ? 'bad' : f.severity === 'medium' ? 'hi' : '';
  return <span className={`st ${tone}`}>{t(`sec.sev.${f.severity}` as Key)}</span>;
}

/** Why the rule raised it, from what it counted. */
function useWhy() {
  const t = useT();
  const fmt = useDateFormat();
  return (f: Finding) => {
    const d = f.detail as Record<string, unknown>;
    const n = (k: string) => { const v = d[k]; return typeof v === 'number' ? v : 0; };
    const s = (k: string) => { const v = d[k]; return typeof v === 'string' ? v : ''; };
    switch (f.rule) {
      case 'sign_in_failures':
        return t('sec.why.sign_in_failures', { n: n('failures') });
      case 'sign_in_spray':
        return t('sec.why.sign_in_spray', { n: n('failures'), names: n('names') });
      case 'new_source':
        return t('sec.why.new_source', { network: s('network'), before: n('sign_ins_before') });
      case 'unusual_hour':
        return t('sec.why.unusual_hour', { hour: String(n('hour_utc')).padStart(2, '0'), before: n('sign_ins_before') });
      case 'access_denied_burst':
        return t('sec.why.access_denied_burst', { n: n('refusals'), reason: s('last_reason') || '—' });
      case 'access_spread':
        return t('sec.why.access_spread', { n: n('accounts') });
      case 'first_privileged_access':
        return t('sec.why.first_privileged_access', { protocol: s('protocol') || '—' });
      case 'secret_stale':
        return t('sec.why.secret_stale', { days: n('days'), at: s('secret_updated_at') ? fmt.date(s('secret_updated_at')) : '—' });
      case 'secret_missing':
        return t('sec.why.secret_missing');
      case 'dormant_account':
        return s('last_used_at') ? t('sec.why.dormant_used', { at: fmt.date(s('last_used_at')) }) : t('sec.why.dormant_never');
    }
  };
}

/** One finding: why, and what a manager does with it. */
function Detail({ org, f, manages, onClose }: { org: string; f: Finding; manages: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const why = useWhy();
  const set = useSetFindingStatus(org);
  const [note, setNote] = useState('');
  const change = (status: FindingStatus) => {
    set.mutate({ id: f.id, status, ...(note.trim() ? { note: note.trim() } : {}) }, { onSuccess: () => { setNote(''); } });
  };
  return (
    <section className="pn" aria-labelledby="sec-detail">
      <div className="sec">
        <b id="sec-detail">{t(`sec.rule.${f.rule}` as Key)}</b> <SeverityTag f={f} />{' '}
        <span className="d">{t(`sec.status.${f.status}` as Key)}</span>
        <span className="r">
          <button type="button" className="btn" onClick={onClose}>
            {t('common.close')}
          </button>
        </span>
      </div>
      <p>{why(f)}</p>
      <div className="set">
        <span className="d">{t('sec.subject')}</span>
        <span>{subjectOf(f) || '—'}</span>
      </div>
      <div className="set">
        <span className="d">{t('sec.seen')}</span>
        <span>
          {t('sec.seenRange', { first: fmt.stamp(f.first_seen), last: fmt.stamp(f.last_seen), n: f.occurrences })}
        </span>
      </div>
      {(f.updated_by_name || f.resolved_by_rule) && (
        <div className="set">
          <span className="d">{t('sec.updated')}</span>
          <span>
            {f.resolved_by_rule ? t('sec.resolvedByRule') : `${f.updated_by_name ?? ''} · ${fmt.stamp(f.updated_at)}`}
            {f.note && <div className="f">{f.note}</div>}
          </span>
        </div>
      )}
      {manages && f.status !== 'resolved' && (
        <div className="actions">
          <input className="box" aria-label={t('sec.note')} placeholder={t('sec.note')} maxLength={500} value={note} onChange={(e) => { setNote(e.target.value); }} />
          {f.status === 'open' ? (
            <button type="button" className="btn" disabled={set.isPending} onClick={() => { change('acknowledged'); }}>
              {t('sec.acknowledge')}
            </button>
          ) : (
            <button type="button" className="btn" disabled={set.isPending} onClick={() => { change('open'); }}>
              {t('sec.reopen')}
            </button>
          )}
          <button type="button" className="btn pri" disabled={set.isPending} onClick={() => { change('resolved'); }}>
            {t('sec.resolve')}
          </button>
        </div>
      )}
      {set.isError && <ErrorLine error={set.error} />}
    </section>
  );
}

/** Security (premium): the organization's findings, filtered and paged on the server. */
export function SecurityPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useSecurity();
  const reads = permissions.has('security:read') || permissions.has('security:manage');
  const manages = permissions.has('security:manage');
  const on = module !== undefined && reads;
  const summary = useSecuritySummary(orgId, on);
  const [f, setF] = useState<FindingQuery>({ status: '', severity: '', rule: '' });
  const findings = useFindings(orgId, f, on);
  const [open, setOpen] = useState<string>();
  if (!module || !reads) {
    return (
      <>
        <div className="head">
          <h1>{t('sec.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{module ? t('sec.noRight') : t('sec.notAvailable')}</p>
        </div>
      </>
    );
  }
  const list = findings.data?.pages.flatMap((p) => p.items) ?? [];
  const selected = list.find((x) => x.id === open);
  const s = summary.data;
  return (
    <>
      <div className="head">
        <h1>{t('sec.title')}</h1>
        <span className="d">{t('sec.subtitle')}</span>
      </div>
      <div className="pad">
        <p className="callout">{module.entitled ? t('sec.rule') : t('sec.readOnly')}</p>
        {summary.isPending ? (
          <Loading />
        ) : summary.isError ? (
          <ErrorLine error={summary.error} />
        ) : (
          <>
            <div className="gauges">
              <Gauge k={t('sec.sev.high')} v={s?.open.high ?? 0} {...((s?.open.high ?? 0) > 0 ? { tone: 'bad' as const } : {})} />
              <Gauge k={t('sec.sev.medium')} v={s?.open.medium ?? 0} {...((s?.open.medium ?? 0) > 0 ? { tone: 'hi' as const } : {})} />
              <Gauge k={t('sec.sev.low')} v={s?.open.low ?? 0} />
              <Gauge k={t('sec.acknowledged')} v={s?.acknowledged ?? 0} />
            </div>
            <p className="f" role="status">
              {s?.read_at ? t('sec.readAt', { at: fmt.stamp(s.read_at) }) : t('sec.neverRead')}
              {s?.scanned_at ? ` · ${t('sec.scannedAt', { at: fmt.stamp(s.scanned_at) })}` : ''}
            </p>
          </>
        )}
        <div className="actions" role="search">
          <select className="box" aria-label={t('sec.filterStatus')} value={f.status} onChange={(e) => { setF({ ...f, status: e.target.value as FindingQuery['status'] }); }}>
            <option value="">{t('sec.current')}</option>
            {(['open', 'acknowledged', 'resolved'] as const).map((x) => (
              <option key={x} value={x}>
                {t(`sec.status.${x}` as Key)}
              </option>
            ))}
          </select>
          <select className="box" aria-label={t('sec.filterSeverity')} value={f.severity} onChange={(e) => { setF({ ...f, severity: e.target.value as FindingQuery['severity'] }); }}>
            <option value="">{t('sec.anySeverity')}</option>
            {SEVERITIES.map((x) => (
              <option key={x} value={x}>
                {t(`sec.sev.${x}` as Key)}
              </option>
            ))}
          </select>
          <select className="box" aria-label={t('sec.filterRule')} value={f.rule} onChange={(e) => { setF({ ...f, rule: e.target.value as FindingQuery['rule'] }); }}>
            <option value="">{t('sec.anyRule')}</option>
            {RULES.map((x) => (
              <option key={x} value={x}>
                {t(`sec.rule.${x}` as Key)}
                {s?.rules[x] ? ` (${String(s.rules[x])})` : ''}
              </option>
            ))}
          </select>
        </div>
      </div>
      {selected && <Detail org={orgId} f={selected} manages={manages} onClose={() => { setOpen(undefined); }} />}
      {findings.isError && <ErrorLine error={findings.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('sec.severity')}</th>
              <th>{t('sec.ruleLabel')}</th>
              <th>{t('sec.subject')}</th>
              <th>{t('sec.occurrences')}</th>
              <th>{t('sec.lastSeen')}</th>
              <th>{t('sec.statusLabel')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {findings.isPending ? t('common.loading') : t('sec.none')}
                </td>
              </tr>
            )}
            {list.map((x) => (
              <tr key={x.id} aria-selected={x.id === open}>
                <td>
                  <SeverityTag f={x} />
                </td>
                <td>
                  <button type="button" className="link" onClick={() => { setOpen(x.id); }}>
                    {t(`sec.rule.${x.rule}` as Key)}
                  </button>
                </td>
                <td className="mono">{subjectOf(x) || '—'}</td>
                <td className="d">{x.occurrences}</td>
                <td className="d">{fmt.stamp(x.last_seen)}</td>
                <td className="d">{t(`sec.status.${x.status}` as Key)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {findings.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={findings.isFetchingNextPage} onClick={() => void findings.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}
