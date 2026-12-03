// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState } from 'react';
import { CopyButton, ErrorLine, Gauge, Loading } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import {
  DIAGNOSTICS_URL,
  INCIDENT_KINDS,
  OBJECTIVE_MAX,
  OBJECTIVE_MIN,
  SCENARIOS,
  durationText,
  summarize,
  useDrillActions,
  useDrills,
  useIncidents,
  useOperations,
  useOverview,
  type Drill,
  type Incident,
  type IncidentKind,
  type OperationsOverview,
  type OperationsState,
  type Scenario,
} from '../lib/operations';
import { useSession } from '../lib/session';

/*
 * Operations & HA (premium ADR-0006): the installation's health over time.
 * The module reads the state once a minute and keeps incidents; a drill
 * measures a recovery the operator causes. The page is the installation's:
 * its administrators run drills, its auditors read.
 */

/** Organizations shown at a time in the state's table. */
const ORG_PAGE = 50;

/** Codes a page may show in words; any other shows as it is. */
const CODES = new Set(['CORE_UNREACHABLE', 'MODULE_NOT_ENTITLED', 'DRILL_RUNNING', 'NOT_FOUND']);

function useCodeText() {
  const t = useT();
  return (code: string | undefined) => {
    if (!code) return '';
    return CODES.has(code) ? `${t(`ops.err.${code}` as Key)} (${code})` : code;
  };
}

function useDuration() {
  const t = useT();
  return (s: number) => durationText(s, t('ops.dayUnit'));
}

function Severity({ i }: { i: Incident }) {
  const t = useT();
  const tone = i.status === 'closed' ? '' : i.severity === 'critical' ? 'bad' : 'hi';
  return <span className={`st ${tone}`}>{t(`ops.sev.${i.severity}` as Key)}</span>;
}

function DrillState({ d }: { d: Drill }) {
  const t = useT();
  const tone = d.status === 'passed' ? 'go' : d.status === 'failed' ? 'bad' : d.status === 'running' ? 'hi' : '';
  return <span className={`st ${tone}`}>{t(`ops.drill.${d.status}` as Key)}</span>;
}

/** The replicas, the checks, the license and the freeze, as last read. */
function Health({ o }: { o: OperationsOverview }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  const st = o.state;
  const versions = new Set(o.replicas.map((r) => r.version));
  const failed = st ? Object.entries(st.control_plane.checks).filter(([, v]) => v !== 'ok') : [];
  return (
    <>
      <div className="gauges">
        <Gauge k={t('ops.openIncidents')} v={o.open_incidents} tone={o.critical_incidents > 0 ? 'bad' : o.open_incidents > 0 ? 'hi' : 'go'} />
        <Gauge k={t('ops.critical')} v={o.critical_incidents} {...(o.critical_incidents > 0 ? { tone: 'bad' as const } : {})} />
        <Gauge k={t('ops.replicas')} v={o.replicas.length} s={versions.size > 1 ? t('ops.versionSkew') : undefined} {...(versions.size > 1 ? { tone: 'hi' as const } : {})} />
        <Gauge k={t('ops.gateways')} v={st?.gateways.length ?? '—'} s={t('ops.gatewaysHint')} />
      </div>
      <p className={o.poll_error ? 'bad' : 'f'} role="status">
        {o.polled_at ? t('ops.polledAt', { at: fmt.stamp(o.polled_at) }) : t('ops.neverPolled')}
        {o.poll_error ? ` · ${code(o.poll_error)}` : ''}
      </p>
      {st?.frozen_since && <p className="callout bad">{t('ops.frozen', { since: fmt.stamp(st.frozen_since) })}</p>}
      {st && (
        <>
          <div className="set">
            <span className="d">{t('ops.controlPlane')}</span>
            <span>
              <span className={st.control_plane.status === 'ready' ? 'go' : 'bad'}>{st.control_plane.status}</span>
              {failed.length > 0 && ` · ${t('ops.failedChecks', { names: failed.map(([k]) => k).join(', ') })}`}
            </span>
          </div>
          {st.license && (
            <div className="set">
              <span className="d">{t('ops.license')}</span>
              <span>
                {st.license.status}
                {st.license.edition ? ` · ${st.license.edition}` : ''}
                {st.license.not_after ? ` · ${t('ops.until', { at: fmt.date(st.license.not_after) })}` : ''}
                {` · ${t('ops.seats', { used: st.license.seats_used, total: st.license.seats_total })}`}
              </span>
            </div>
          )}
        </>
      )}
      {o.replicas.length > 0 && (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('ops.replica')}</th>
                <th>{t('ops.version')}</th>
                <th>{t('ops.seenAt')}</th>
              </tr>
            </thead>
            <tbody>
              {o.replicas.map((r) => (
                <tr key={r.instance}>
                  <td className="mono">{r.instance}</td>
                  <td className={versions.size > 1 ? 'hi' : ''}>{r.version}</td>
                  <td className="d">{fmt.stamp(r.seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

/** Gateways, audit export destinations and organizations, as last read: the organizations searchable, a page at a time. */
function StateTables({ st }: { st: OperationsState }) {
  const t = useT();
  const fmt = useDateFormat();
  const [q, setQ] = useState('');
  const [shown, setShown] = useState(ORG_PAGE);
  const needle = useDebounced(q.trim().toLowerCase(), 200);
  const at = new Date(st.generated_at).getTime();
  const orgs = useMemo(
    () => st.organizations.filter((o) => needle === '' || o.slug.toLowerCase().includes(needle) || o.name.toLowerCase().includes(needle)),
    [st.organizations, needle],
  );
  return (
    <>
      <div className="head">
        <h2>{t('ops.gateways')}</h2>
      </div>
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('ops.identity')}</th>
              <th>{t('ops.open')}</th>
              <th>{t('ops.lastReport')}</th>
            </tr>
          </thead>
          <tbody>
            {st.gateways.length === 0 && (
              <tr>
                <td colSpan={3} className="empty">
                  {t('ops.noGateways')}
                </td>
              </tr>
            )}
            {st.gateways.map((g) => (
              <tr key={g.identity}>
                <td className="mono">{g.identity}</td>
                <td>{fmt.number(g.open)}</td>
                <td className="d">{g.seen_at ? fmt.stamp(g.seen_at) : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="head">
        <h2>{t('ops.destinations')}</h2>
      </div>
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('ops.name')}</th>
              <th>{t('ops.kind')}</th>
              <th>{t('ops.lastDelivery')}</th>
              <th>{t('ops.backlog')}</th>
            </tr>
          </thead>
          <tbody>
            {st.audit_destinations.length === 0 && (
              <tr>
                <td colSpan={4} className="empty">
                  {t('ops.noDestinations')}
                </td>
              </tr>
            )}
            {st.audit_destinations.map((d) => (
              <tr key={d.id}>
                <td>
                  {d.name}
                  {d.failing_since && <div className="f bad">{t('ops.failingSince', { at: fmt.stamp(d.failing_since) })}</div>}
                </td>
                <td className="d">{d.kind}</td>
                <td className="d">{d.last_delivery_at ? fmt.stamp(d.last_delivery_at) : '—'}</td>
                <td className={d.backlog > 0 ? 'hi' : ''}>{fmt.number(d.backlog)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="head">
        <h2>{t('ops.organizations')}</h2>
        <span className="r">
          <input
            className="box"
            type="search"
            aria-label={t('ops.searchOrgs')}
            placeholder={t('ops.searchOrgs')}
            value={q}
            onChange={(e) => { setQ(e.target.value); setShown(ORG_PAGE); }}
          />
        </span>
      </div>
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('ops.organization')}</th>
              <th>{t('ops.connectors')}</th>
              <th>{t('ops.relays')}</th>
              <th>{t('ops.directories')}</th>
              <th>{t('ops.checkpoint')}</th>
              <th>{t('ops.freezes')}</th>
            </tr>
          </thead>
          <tbody>
            {orgs.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {t('ops.noOrgs')}
                </td>
              </tr>
            )}
            {orgs.slice(0, shown).map((o) => {
              const s = summarize(o, at);
              return (
                <tr key={o.id}>
                  <td>
                    {o.name} <span className="d mono">{o.slug}</span>
                  </td>
                  <td className={s.connectorsSeen < s.connectors ? 'hi' : ''}>{s.connectors ? `${String(s.connectorsSeen)} / ${String(s.connectors)}` : '—'}</td>
                  <td className={s.relaysLinked < s.relays ? 'hi' : ''}>{s.relays ? `${String(s.relaysLinked)} / ${String(s.relays)}` : '—'}</td>
                  <td className={s.directoriesFailing > 0 ? 'bad' : ''}>
                    {s.directories ? (s.directoriesFailing > 0 ? t('ops.dirFailing', { n: s.directoriesFailing, total: s.directories }) : t('ops.dirOk', { total: s.directories })) : '—'}
                  </td>
                  <td className="d">{o.checkpoint_at ? fmt.stamp(o.checkpoint_at) : '—'}</td>
                  <td className={o.freezes > 0 ? 'bad' : ''}>{o.freezes || '—'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {orgs.length > shown && (
          <p className="pad">
            <button type="button" className="btn" onClick={() => { setShown(shown + ORG_PAGE); }}>
              {t('ops.moreOrgs', { n: orgs.length - shown })}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

function Incidents() {
  const t = useT();
  const fmt = useDateFormat();
  const duration = useDuration();
  const [status, setStatus] = useState<'open' | 'closed'>('open');
  const [kind, setKind] = useState<IncidentKind | ''>('');
  const incidents = useIncidents({ status, kind });
  const list = incidents.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <div className="pad actions">
        <div className="seg-tabs" role="tablist" aria-label={t('ops.incidents')}>
          {(['open', 'closed'] as const).map((s) => (
            <button key={s} type="button" role="tab" className="seg" aria-selected={status === s} onClick={() => { setStatus(s); }}>
              {t(`ops.inc.${s}` as Key)}
            </button>
          ))}
        </div>
        <label htmlFor="ops-kind" className="d">
          {t('ops.kind')}
        </label>
        <select id="ops-kind" className="box" value={kind} onChange={(e) => { setKind(e.target.value as IncidentKind | ''); }}>
          <option value="">{t('ops.allKinds')}</option>
          {INCIDENT_KINDS.map((k) => (
            <option key={k} value={k}>
              {t(`ops.kind.${k}` as Key)}
            </option>
          ))}
        </select>
      </div>
      {incidents.isError && <ErrorLine error={incidents.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('ops.severity')}</th>
              <th>{t('ops.what')}</th>
              <th>{t('ops.subject')}</th>
              <th>{t('ops.since')}</th>
              <th>{status === 'open' ? '' : t('ops.duration')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  {incidents.isPending ? t('common.loading') : status === 'open' ? t('ops.noOpen') : t('ops.noClosed')}
                </td>
              </tr>
            )}
            {list.map((i) => (
              <tr key={i.id}>
                <td>
                  <Severity i={i} />
                </td>
                <td>{t(`ops.kind.${i.kind}` as Key)}</td>
                <td>
                  <span className="mono">{i.subject}</span>
                  {i.org_slug && <span className="d"> · {i.org_slug}</span>}
                </td>
                <td className="d">
                  {fmt.stamp(i.opened_at)}
                  {i.closed_at && ` → ${fmt.stamp(i.closed_at)}`}
                </td>
                <td className="d">{i.duration_seconds !== undefined ? duration(i.duration_seconds) : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {incidents.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={incidents.isFetchingNextPage} onClick={() => void incidents.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

function DrillStarter() {
  const t = useT();
  const { start } = useDrillActions();
  const [scenario, setScenario] = useState<Scenario>('gateway_loss');
  const [minutes, setMinutes] = useState('15');
  const [note, setNote] = useState('');
  const m = Math.round(Number(minutes));
  const valid = Number.isFinite(m) && m >= OBJECTIVE_MIN && m <= OBJECTIVE_MAX;
  return (
    <form
      className="form"
      aria-label={t('ops.startDrill')}
      onSubmit={(e) => {
        e.preventDefault();
        if (!valid) return;
        start.mutate({ scenario, objective_seconds: m * 60, ...(note.trim() ? { note: note.trim() } : {}) }, { onSuccess: () => { setNote(''); } });
      }}
    >
      <label htmlFor="ops-scenario" className="d">
        {t('ops.scenario')}
      </label>
      <select id="ops-scenario" className="box" value={scenario} onChange={(e) => { setScenario(e.target.value as Scenario); }}>
        {SCENARIOS.map((s) => (
          <option key={s} value={s}>
            {t(`ops.sc.${s}` as Key)}
          </option>
        ))}
      </select>
      <p className="full f">{t(`ops.scHint.${scenario}` as Key)}</p>
      <label htmlFor="ops-objective" className="d">
        {t('ops.objective')}
      </label>
      <span>
        <input
          id="ops-objective"
          className="box"
          type="number"
          min={OBJECTIVE_MIN}
          max={OBJECTIVE_MAX}
          value={minutes}
          onChange={(e) => { setMinutes(e.target.value); }}
        />{' '}
        <span className="d">{t('ops.minutes')}</span>
      </span>
      <label htmlFor="ops-note" className="d">
        {t('ops.note')}
      </label>
      <input id="ops-note" className="box" maxLength={500} value={note} onChange={(e) => { setNote(e.target.value); }} />
      <div className="full">
        <button type="submit" className="btn pri" disabled={start.isPending || !valid}>
          {t('ops.startDrill')}
        </button>
      </div>
      {start.isError && (
        <div className="full">
          <ErrorLine error={start.error} />
        </div>
      )}
    </form>
  );
}

/** The running drill: what it waits for, and how the operator ends it. */
function RunningDrill({ d, ends }: { d: Drill; ends: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const duration = useDuration();
  const { end } = useDrillActions();
  const [note, setNote] = useState('');
  const finish = (recovered: boolean) => {
    end.mutate({ id: d.id, recovered, ...(note.trim() ? { note: note.trim() } : {}) });
  };
  return (
    <section className="pn" aria-labelledby="ops-running">
      <div className="sec">
        <b id="ops-running">{t('ops.running', { scenario: t(`ops.sc.${d.scenario}` as Key) })}</b> <DrillState d={d} />
      </div>
      <p>
        {t('ops.runningSince', { at: fmt.stamp(d.started_at), by: d.started_by.name, objective: duration(d.objective_seconds) })}
      </p>
      <p className={d.detected_at ? 'hi' : 'f'}>{d.detected_at ? t('ops.detectedAt', { at: fmt.stamp(d.detected_at) }) : t('ops.waiting')}</p>
      {d.recovered_at && <p className="go">{t('ops.recoveredAt', { at: fmt.stamp(d.recovered_at) })}</p>}
      {ends && (
        <div className="actions">
          <input className="box" aria-label={t('ops.endNote')} placeholder={t('ops.endNote')} maxLength={500} value={note} onChange={(e) => { setNote(e.target.value); }} />
          <button type="button" className="btn pri" disabled={end.isPending} onClick={() => { finish(true); }}>
            {t('ops.endRecovered')}
          </button>
          <button type="button" className="btn kill" disabled={end.isPending} onClick={() => { finish(false); }}>
            {t('ops.endNotRecovered')}
          </button>
        </div>
      )}
      {end.isError && <ErrorLine error={end.error} />}
    </section>
  );
}

function Drills({ starts, ends }: { starts: boolean; ends: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const duration = useDuration();
  const drills = useDrills();
  const list = drills.data?.pages.flatMap((p) => p.items) ?? [];
  const running = list.find((d) => d.status === 'running');
  return (
    <>
      <div className="pad">
        <p className="f">{t('ops.drillRule')}</p>
      </div>
      {running ? <RunningDrill d={running} ends={ends} /> : starts && !drills.isPending && <DrillStarter />}
      {drills.isError && <ErrorLine error={drills.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('ops.statusLabel')}</th>
              <th>{t('ops.scenario')}</th>
              <th>{t('ops.startedAt')}</th>
              <th>{t('ops.objective')}</th>
              <th>{t('ops.recovery')}</th>
              <th>SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {drills.isPending ? t('common.loading') : t('ops.noDrills')}
                </td>
              </tr>
            )}
            {list.map((d) => (
              <tr key={d.id}>
                <td>
                  <DrillState d={d} />
                </td>
                <td>
                  {t(`ops.sc.${d.scenario}` as Key)}
                  {d.note && <div className="f">{d.note}</div>}
                </td>
                <td className="d">
                  {fmt.stamp(d.started_at)} · {d.started_by.name}
                </td>
                <td className="d">{duration(d.objective_seconds)}</td>
                <td className={d.status === 'failed' ? 'bad' : d.status === 'passed' ? 'go' : 'd'}>
                  {d.recovery_seconds !== undefined ? duration(d.recovery_seconds) : '—'}
                  {d.end_note && <div className="f">{d.end_note}</div>}
                </td>
                <td className="d mono">
                  {d.sha256 && (
                    <>
                      <span title={d.sha256}>{d.sha256.slice(0, 16)}…</span> <CopyButton text={d.sha256} label={t('ops.copyDigest')} />
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {drills.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={drills.isFetchingNextPage} onClick={() => void drills.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

type Tab = 'health' | 'incidents' | 'drills';

/** Operations (premium): the installation's health, its incidents and its recovery drills. */
export function OperationsPage() {
  const t = useT();
  const { permissions } = useSession();
  const module = useOperations();
  const entitled = module?.entitled ?? false;
  const reads = permissions.has('installation:operations:read') || permissions.has('installation:operations:manage');
  const manages = permissions.has('installation:operations:manage');
  const overview = useOverview(module !== undefined && reads);
  const [tab, setTab] = useState<Tab>('health');
  if (!module || !reads) {
    return (
      <>
        <div className="head">
          <h1>{t('ops.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{module ? t('ops.noRight') : t('ops.notAvailable')}</p>
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head">
        <h1>{t('ops.title')}</h1>
        <span className="d">{t('ops.subtitle')}</span>
        {manages && entitled && (
          <span className="r">
            <a className="btn" href={DIAGNOSTICS_URL} download="bastionos-diagnostics.json">
              {t('ops.diagnostics')}
            </a>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{entitled ? t('ops.rule') : t('ops.readOnly')}</p>
        <div className="seg-tabs" role="tablist" aria-label={t('ops.title')}>
          {(['health', 'incidents', 'drills'] as const).map((x) => (
            <button key={x} type="button" role="tab" className="seg" aria-selected={tab === x} onClick={() => { setTab(x); }}>
              {t(`ops.tab.${x}` as Key)}
            </button>
          ))}
        </div>
      </div>
      {tab === 'health' &&
        (overview.isPending ? (
          <Loading />
        ) : overview.isError ? (
          <ErrorLine error={overview.error} />
        ) : (
          <>
            <div className="pad">
              <Health o={overview.data} />
            </div>
            {overview.data.state && <StateTables st={overview.data.state} />}
          </>
        ))}
      {tab === 'incidents' && <Incidents />}
      {tab === 'drills' && <Drills starts={manages && entitled} ends={manages} />}
    </>
  );
}
