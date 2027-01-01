// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { SystemStatus } from '../components/SystemStatus';
import { ToDo } from '../components/ToDo';
import { UpdateInline } from '../components/UpdateNotice';
import { ErrorLine, Gauge } from '../components/ui';
import { duration, useConnectionActivity, useConnections, type ConnectionActivity } from '../lib/connections';
import { dateTag, useDateFormat, useLang, useT } from '../lib/i18n';
import { useSummary } from '../lib/inventory';
import { useSession } from '../lib/session';

const PERIODS = [
  [7, 'cd.days7'],
  [30, 'cd.days30'],
] as const;

/** Connections per day as columns, the failed ones apart at the top, today in the accent. */
function PerDay({ days }: { days: ConnectionActivity['days'] }) {
  const t = useT();
  const lang = useLang();
  const max = Math.max(1, ...days.map((d) => d.connections));
  const total = days.reduce((n, d) => n + d.connections, 0);
  const many = days.length > 10;
  const label = (day: string) => new Date(`${day}T12:00:00`).toLocaleDateString(dateTag(lang), many ? { day: 'numeric' } : { weekday: 'short', day: 'numeric' });
  return (
    <figure className="cd-cols" role="img" aria-label={t('cd.chart', { n: days.length, total })}>
      {days.map((d, i) => (
        <div className={`cd-col${i === days.length - 1 ? ' today' : ''}`} key={d.day} title={`${d.day} · ${String(d.connections)} (${t('cd.failed')} ${String(d.failed)})`}>
          {!many && <span className="cd-col-v">{d.connections}</span>}
          <span className="cd-col-bar" style={{ height: `${String((d.connections / max) * 100)}%` }}>
            <i className="cd-col-f" style={{ height: d.connections ? `${String((d.failed / d.connections) * 100)}%` : 0 }} />
          </span>
          <span className="cd-col-l">{label(d.day)}</span>
        </div>
      ))}
    </figure>
  );
}

/** The administrator's first page: four figures, the connections per day, what waits, the sessions online. */
export function DashboardPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const [days, setDays] = useState(7);
  const canSessions = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const summary = useSummary(orgId);
  const activity = useConnectionActivity(orgId, days, canSessions);
  const live = useConnections(canSessions ? orgId : '', true, undefined, 5);
  const s = summary.data;
  const a = activity.data;
  const today = a?.days.at(-1);
  const yesterday = a?.days.at(-2);
  // Durations as of the last refresh of the open sessions (every 5 s).
  const now = new Date(live.dataUpdatedAt);

  return (
    <>
      <div className="head">
        <h1>{t('dash.title')}</h1>
      </div>
      {summary.isError && <ErrorLine error={summary.error} />}
      <div className="gauges">
        <Gauge icon="assets" k={t('cd.assets')} v={s ? fmt.number(s.assets_active) : '·'} s={s ? t('dash.disabled', { n: s.assets_disabled }) : ''} to="/admin/assets" />
        <Gauge icon="accounts" k={t('cd.accounts')} v={s ? fmt.number(s.accounts_active) : '·'} s={s ? t('dash.privileged', { n: s.accounts_privileged }) : ''} to="/admin/accounts" />
        {canSessions && (
          <>
            <Gauge icon="sessions" k={t('cd.today')} v={today ? fmt.number(today.connections) : '·'} s={yesterday ? t('cd.yesterday', { n: yesterday.connections }) : ''} to="/admin/sessions" />
            <Gauge icon="users" k={t('cd.users')} v={a ? fmt.number(a.users) : '·'} s={t('cd.overPeriod')} />
          </>
        )}
      </div>
      <div className="cd-row">
        <section className="pn">
          <div className="sec">
            <h2>{t('cd.perDay')}</h2>
            {canSessions && (
              <span className="tabs end" role="group" aria-label={t('cd.period')}>
                {PERIODS.map(([n, label]) => (
                  <button
                    key={n}
                    type="button"
                    className={`tab${n === days ? ' on' : ''}`}
                    aria-pressed={n === days}
                    aria-label={t(label)}
                    title={t(label)}
                    onClick={() => {
                      setDays(n);
                    }}
                  >
                    {t('cd.nDays', { n })}
                  </button>
                ))}
              </span>
            )}
          </div>
          {!canSessions ? <p className="d">{t('cd.noSessionsPerm')}</p> : activity.isError ? <ErrorLine error={activity.error} /> : a ? <PerDay days={a.days} /> : <p className="d">·</p>}
        </section>
        <ToDo />
      </div>
      <section className="pn">
        <div className="sec">
          <h2>{t('cd.liveTitle')}</h2>
          {canSessions && (
            <Link className="end" to="/admin/sessions">
              {t('cd.all')}
            </Link>
          )}
        </div>
        {!canSessions ? (
          <p className="d">{t('cd.noSessionsPerm')}</p>
        ) : live.data?.items.length === 0 ? (
          <p className="d">{t('cd.noLive')}</p>
        ) : (
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('cd.user')}</th>
                  <th>{t('cd.asset')}</th>
                  <th>{t('cd.account')}</th>
                  <th className="num">{t('cd.duration')}</th>
                </tr>
              </thead>
              <tbody>
                {live.data?.items.map((c) => (
                  <tr key={c.id}>
                    <td>{c.username}</td>
                    <td>
                      <Link to={`/admin/sessions/${c.id}/recordings`}>{c.asset_name}</Link>
                    </td>
                    <td className="d">{c.account_username}</td>
                    <td className="num">{duration(c.started_at ?? c.authorized_at, now)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="pn">
        <div className="sec">
          <h2>{t('cd.controlPlane')}</h2>
        </div>
        <SystemStatus after={<UpdateInline />} />
      </section>
    </>
  );
}
