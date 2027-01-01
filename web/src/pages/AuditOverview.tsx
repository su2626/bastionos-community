// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { AssetLink } from '../components/AssetLink';
import { useState } from 'react';
import { Link } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { useAuditSummary, type AuditSummary } from '../lib/audit';
import { useEventWords } from '../lib/auditText';
import { useConnectionActivity } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import { useAuditEvents } from '../lib/inventory';
import type { Key } from '../lib/messages';
import { useSecurity, useSecuritySummary } from '../lib/security';
import { useSession } from '../lib/session';

/*
 * The audit space's dashboard (EP-AUD-02): what happened over the last 7
 * or 30 days, kind by kind, with a bar per day; who was most active; the
 * latest failures in words; the assets most used; the open detections.
 * Every figure leads to the list behind it.
 */

type Counts = AuditSummary['totals'];

interface Row {
  key: keyof Counts;
  label: Key;
  to: string;
  /** A failure: shown in red when there is one. */
  bad?: boolean;
}

const ROWS: Row[] = [
  { key: 'sessions', label: 'ao.sessions', to: '/admin/sessions' },
  { key: 'commands', label: 'ao.commands', to: '/admin/commands' },
  { key: 'commands_refused', label: 'ao.commandsRefused', to: '/admin/audit?category=command&outcome=failure', bad: true },
  { key: 'transfers', label: 'ao.transfers', to: '/admin/audit/transfers' },
  { key: 'access_denied', label: 'ao.accessDenied', to: '/admin/audit/access?outcome=failure', bad: true },
  { key: 'logins', label: 'ao.logins', to: '/admin/audit/logins?outcome=success' },
  { key: 'logins_failed', label: 'ao.loginsFailed', to: '/admin/audit/logins?outcome=failure', bad: true },
  { key: 'admin_changes', label: 'ao.adminChanges', to: '/admin/audit/changes' },
  { key: 'events', label: 'ao.events', to: '/admin/audit' },
];

/** One bar per day, scaled to the period's busiest day. */
function DayBars({ values, label }: { values: number[]; label: string }) {
  const max = Math.max(1, ...values);
  // About 160 px whatever the period: wide bars over a week, thin over a month.
  const gap = values.length > 14 ? 1 : 3;
  const w = Math.max(3, Math.floor(160 / values.length) - gap);
  const h = 18;
  return (
    <svg className="day-bars" role="img" aria-label={label} width={values.length * (w + gap)} height={h} viewBox={`0 0 ${String(values.length * (w + gap))} ${String(h)}`}>
      {values.map((v, i) => {
        const bh = v === 0 ? 1 : Math.max(2, Math.round((v / max) * h));
        return <rect key={i} x={i * (w + gap)} y={h - bh} width={w} height={bh} className={v === 0 ? 'zero' : undefined} />;
      })}
    </svg>
  );
}

export function AuditOverviewPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const [days, setDays] = useState(7);
  const summary = useAuditSummary(orgId, days);
  const failures = useAuditEvents(orgId, 8, undefined, true, { outcome: 'failure' });
  const activity = useConnectionActivity(orgId, days, permissions.has('sessions:read'));
  const security = useSecurity();
  const alerts = useSecuritySummary(orgId, security !== undefined).data;
  const words = useEventWords();
  const failed = failures.data?.items ?? [];
  const assets = activity.data?.top_assets;
  // A summary without totals (an older server) shows nothing rather than failing.
  const s = summary.data?.totals ? summary.data : undefined;

  return (
    <>
      <div className="head">
        <h1>{t('cls.auditOverview')}</h1>
        <span className="d">{org?.display_name}</span>
        <span className="r tabs" role="group" aria-label={t('ao.period')}>
          {[7, 30].map((d) => (
            <button key={d} type="button" className={`tab${d === days ? ' on' : ''}`} aria-pressed={d === days} onClick={() => { setDays(d); }}>
              {t('ao.days', { n: d })}
            </button>
          ))}
        </span>
      </div>
      {summary.isError && <ErrorLine error={summary.error} />}
      <section className="pn ao-figures" aria-label={t('ao.figures')}>
        {!s ? (
          <Loading />
        ) : (
          <div className="ao-cols">
            {[ROWS.slice(0, 5), ROWS.slice(5)].map((rows, i) => (
              <table className="fit" key={i}>
                <tbody>
                  {rows.map((r) => {
                    const n = s.totals[r.key];
                    const tone = r.bad && n > 0 ? 'bad' : '';
                    return (
                      <tr key={r.key}>
                        <td>
                          <Link className="link" to={r.to}>{t(r.label)}</Link>
                        </td>
                        <td className={`num ao-total ${tone}`}>{fmt.number(n)}</td>
                        <td className={`ao-bars ${tone}`}>
                          <DayBars values={s.days.map((d) => d[r.key])} label={t('ao.perDay', { what: t(r.label) })} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ))}
          </div>
        )}
      </section>
      <div className="panes">
        <section className="pn" aria-label={t('ao.top')}>
          <div className="sec">
            <b>{t('ao.top')}</b>
          </div>
          {s && s.top_users.length === 0 && <p className="d">{t('ao.nobody')}</p>}
          {s && s.top_users.length > 0 && (
            <table className="fit">
              <thead>
                <tr>
                  <th>{t('audit.actor')}</th>
                  <th className="num">{t('ao.colSessions')}</th>
                  <th className="num" title={t('ao.commandsRefused')}>{t('ao.colRefused')}</th>
                </tr>
              </thead>
              <tbody>
                {s.top_users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <Link className="link" to={`/admin/audit?actor=${encodeURIComponent(u.id)}&who=${encodeURIComponent(u.display ?? u.id)}`}>
                        {u.display ?? u.id.slice(0, 8)}
                      </Link>
                    </td>
                    <td className="num">{u.sessions}</td>
                    <td className={`num${u.commands_refused > 0 ? ' bad' : ' f'}`}>{u.commands_refused}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
        <section className="pn ao-fail" aria-label={t('ao.failures')}>
          <div className="sec">
            <b>{t('ao.failures')}</b>
          </div>
          {failures.isError && <ErrorLine error={failures.error} />}
          {failures.data && failed.length === 0 && <p className="d">{t('ao.noFailure')}</p>}
          {failed.map((ev) => {
            const d = words(ev);
            return (
              <div className="ev" key={ev.envelope.id}>
                <span className="d">{fmt.dateTime(ev.envelope.time)}</span>
                <span className="bad" title={d.schema}>{d.what}</span>
                <span className="d">{[d.actor, d.detail].filter(Boolean).join(' · ')}</span>
              </div>
            );
          })}
          <Link className="hi" to="/admin/audit?outcome=failure">{t('ao.allFailures')} →</Link>
        </section>
        <section className="pn" aria-label={t('ao.assets')}>
          {assets && (
            <>
              <div className="sec">
                <b>{t('ao.assets')}</b>
              </div>
              {assets.length === 0 && <p className="d">{t('ao.nobody')}</p>}
              {assets.map((a) => (
                <div className="hb" key={a.asset_id}>
                  <AssetLink className="link" id={a.asset_id} name={a.asset_name} />
                  <span className="num d">{a.connections}</span>
                </div>
              ))}
            </>
          )}
          {alerts?.open && (
            <>
              <div className="sec pad-top">
                <b>{t('cls.security')}</b>
              </div>
              <Link className="link" to="/admin/security">
                {t('ao.alerts', { high: alerts.open.high ?? 0, medium: alerts.open.medium ?? 0, low: alerts.open.low ?? 0 })}
              </Link>
            </>
          )}
        </section>
      </div>
    </>
  );
}
