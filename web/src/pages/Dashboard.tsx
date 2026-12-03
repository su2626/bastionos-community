// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { SystemStatus } from '../components/SystemStatus';
import { UpdateInline } from '../components/UpdateNotice';
import { ErrorLine, Gauge, Meter } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { describeEvent } from '../lib/audit';
import { useAssets, useAuditEvents, usePlatforms, useSummary } from '../lib/inventory';
import { useSession } from '../lib/session';
import { skinOf } from '../lib/themes';
import { ClassicDashboard } from './ClassicDashboard';

export function DashboardPage() {
  const { session } = useSession();
  return skinOf(session.preferences.ui_theme) === 'classic' ? <ClassicDashboard /> : <ConsoleDashboard />;
}

function ConsoleDashboard() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const summary = useSummary(orgId);
  const platforms = usePlatforms();
  const assets = useAssets(orgId, { status: 'active' }, 500);
  const canAudit = permissions.has('audit:read') || permissions.has('installation:audit:read');
  const events = useAuditEvents(orgId, 8, undefined, canAudit);

  const s = summary.data;
  const byPlatform = new Map<string, number>();
  for (const a of assets.data?.items ?? []) byPlatform.set(a.platform, (byPlatform.get(a.platform) ?? 0) + 1);
  const tops = [...byPlatform.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  const max = tops[0]?.[1] ?? 0;
  const platformName = (id: string) => platforms.data?.items.find((p) => p.id === id)?.display_name ?? id;

  return (
    <>
      <div className="head">
        <h1>{t('dash.title')}</h1>
        <span className="d">{org?.display_name}</span>
      </div>
      {summary.isError && <ErrorLine error={summary.error} />}
      <div className="gauges">
        <Gauge
          k={t('dash.assets')}
          v={s ? fmt.number(s.assets_active) : '·'}
          s={s ? t('dash.disabled', { n: s.assets_disabled }) : ''}
          to="/admin/assets"
        />
        <Gauge
          k={t('dash.noAccount')}
          v={s ? fmt.number(s.assets_without_account) : '·'}
          s={t('dash.noAccountHint')}
          {...(s && s.assets_without_account > 0 ? { tone: 'hi' as const } : {})}
        />
        <Gauge k={t('dash.accounts')} v={s ? fmt.number(s.accounts_active) : '·'} s={s ? t('dash.privileged', { n: s.accounts_privileged }) : ''} />
        <Gauge k={t('dash.noSecret')} v={s ? fmt.number(s.accounts_without_secret) : '·'} s={t('dash.noSecretHint')} />
        <Gauge k={t('dash.nodes')} v={s ? fmt.number(s.nodes) : '·'} s={t('dash.nodesHint')} />
      </div>
      <div className="panes">
        <section className="pn">
          <div className="sec">
            <b>{t('dash.byPlatform')}</b> {t('dash.activeAssets')}
          </div>
          {tops.length === 0 && (
            <p className="d">
              {t('dash.empty')} <Link className="hi" to="/admin/assets?new=1">{t('assets.new')} →</Link>
            </p>
          )}
          {tops.map(([id, n]) => (
            <div className="hb" key={id}>
              <span>{platformName(id)}</span>
              <Meter value={n} max={max} width={24} label={`${platformName(id)}: ${String(n)}`} />
              <span className="num d">{n}</span>
            </div>
          ))}
          {assets.data?.next_cursor && <p className="f">{t('dash.first500')}</p>}
        </section>
        <section className="pn">
          <div className="sec">
            <b>{t('dash.events')}</b> {t('dash.latest')}
          </div>
          {!canAudit && <p className="d">{t('dash.noAudit')}</p>}
          {events.isError && <ErrorLine error={events.error} />}
          {events.data?.items.length === 0 && <p className="d">{t('dash.noEvents')}</p>}
          {events.data?.items.map((ev) => {
            const d = describeEvent(ev);
            return (
              <div className="ev" key={ev.envelope.id}>
                <span className="d">{fmt.time(ev.envelope.time)}</span>
                <span className={`st ${d.tone}`}>{d.tag}</span>
                <span>{d.text}</span>
              </div>
            );
          })}
          {canAudit && (
            <Link className="hi" to="/admin/audit">
              {t('dash.fullAudit')} →
            </Link>
          )}
        </section>
        <section className="pn">
          <div className="sec">
            <b>{t('dash.controlPlane')}</b>
          </div>
          <SystemStatus after={<UpdateInline />} />
        </section>
      </div>
      <div className="keys">
        <span>
          <kbd>g a</kbd>
          {t('rail.assets')}
        </span>
        <span>
          <kbd>g p</kbd>
          {t('rail.settings')}
        </span>
        <span>
          <kbd>g h</kbd>
          {t('rail.portal')}
        </span>
      </div>
    </>
  );
}
