// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from "react";
import { Link } from "react-router";
import { SystemStatus } from "../components/SystemStatus";
import { UpdateInline } from "../components/UpdateNotice";
import { ErrorLine, Gauge } from "../components/ui";
import { describeEvent } from "../lib/audit";
import {
  useConnectionActivity,
  useConnections,
  type ConnectionActivity,
} from "../lib/connections";
import { useDateFormat, useLang, useT } from "../lib/i18n";
import {
  useAssets,
  useAuditEvents,
  usePlatforms,
  useSummary,
} from "../lib/inventory";
import { useSession } from "../lib/session";

/** Minutes since a time, as "12 min" or "1 h 05". */
function since(iso: string | undefined, now: number): string {
  if (!iso) return "·";
  const m = Math.max(0, Math.floor((now - new Date(iso).getTime()) / 60000));
  return m < 60
    ? `${String(m)} min`
    : `${String(Math.floor(m / 60))} h ${String(m % 60).padStart(2, "0")}`;
}

/** Horizontal bars: a label, a bar scaled on the largest value, the value. */
function Bars({ rows }: { rows: { key: string; label: string; n: number }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <div className="cd-hbars">
      {rows.map((r) => (
        <div className="cd-hb" key={r.key}>
          <span className="cd-hb-l">{r.label}</span>
          <span className="cd-hb-t" aria-hidden="true">
            <i style={{ width: `${String((r.n / max) * 100)}%` }} />
          </span>
          <span className="num d">{r.n}</span>
        </div>
      ))}
    </div>
  );
}

/** Connections per day as columns, the failed ones as a lighter part on top. */
function PerDay({ days }: { days: ConnectionActivity["days"] }) {
  const t = useT();
  const lang = useLang();
  const max = Math.max(1, ...days.map((d) => d.connections));
  const total = days.reduce((n, d) => n + d.connections, 0);
  const many = days.length > 10;
  const label = (day: string) =>
    new Date(`${day}T12:00:00`).toLocaleDateString(
      lang === "fr" ? "fr-FR" : "en-GB",
      many ? { day: "numeric" } : { weekday: "short", day: "numeric" },
    );
  return (
    <figure
      className="cd-cols"
      role="img"
      aria-label={t("cd.chart", { n: days.length, total })}
    >
      {days.map((d) => (
        <div
          className="cd-col"
          key={d.day}
          title={`${d.day} · ${String(d.connections)} (${t("cd.failed")} ${String(d.failed)})`}
        >
          {!many && <span className="cd-col-v">{d.connections}</span>}
          <span
            className="cd-col-bar"
            style={{ height: `${String((d.connections / max) * 100)}%` }}
          >
            <i
              className="cd-col-f"
              style={{
                height: d.connections
                  ? `${String((d.failed / d.connections) * 100)}%`
                  : 0,
              }}
            />
          </span>
          <span className="cd-col-l">{label(d.day)}</span>
        </div>
      ))}
    </figure>
  );
}

/**
 * The administrator's dashboard of the classic layout: figures on top,
 * connection activity and recent events, then the sessions online, the
 * most used assets and the assets by platform (ADR-0015).
 */
export function ClassicDashboard() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? "";
  const [days, setDays] = useState(7);
  const canSessions =
    permissions.has("sessions:read") ||
    permissions.has("installation:organizations:read");
  const canAudit =
    permissions.has("audit:read") || permissions.has("installation:audit:read");
  const summary = useSummary(orgId);
  const activity = useConnectionActivity(orgId, days, canSessions);
  const live = useConnections(canSessions ? orgId : "", true, undefined, 5);
  const events = useAuditEvents(orgId, 6, undefined, canAudit);
  const assets = useAssets(orgId, { status: "active" }, 500);
  const platforms = usePlatforms();
  const s = summary.data;
  const a = activity.data;
  const today = a?.days.at(-1);
  const yesterday = a?.days.at(-2);
  // Durations as of the last refresh of the open sessions (every 5 s).
  const now = live.dataUpdatedAt;

  const byPlatform = new Map<string, number>();
  for (const x of assets.data?.items ?? [])
    byPlatform.set(x.platform, (byPlatform.get(x.platform) ?? 0) + 1);
  const platformName = (id: string) =>
    platforms.data?.items.find((p) => p.id === id)?.display_name ?? id;
  const platformRows = [...byPlatform.entries()]
    .sort((x, y) => y[1] - x[1])
    .slice(0, 6)
    .map(([id, n]) => ({ key: id, label: platformName(id), n }));

  return (
    <div className="cd">
      <div className="head">
        <h1>{t("dash.title")}</h1>
        <span className="d">
          {org?.display_name}
          {activity.dataUpdatedAt > 0 &&
            ` · ${t("cd.updated", { time: fmt.time(new Date(activity.dataUpdatedAt).toISOString()) })}`}
        </span>
        {canSessions && (
          <label className="r field-inline">
            <span className="sr-only">{t("cd.period")}</span>
            <select
              className="in"
              value={days}
              onChange={(e) => {
                setDays(Number(e.target.value));
              }}
            >
              <option value={7}>{t("cd.days7")}</option>
              <option value={30}>{t("cd.days30")}</option>
            </select>
          </label>
        )}
      </div>
      {summary.isError && <ErrorLine error={summary.error} />}
      <div className="gauges">
        <Gauge
          k={t("cd.assets")}
          v={s ? fmt.number(s.assets_active) : "·"}
          s={s ? t("dash.disabled", { n: s.assets_disabled }) : ""}
          to="/admin/assets"
        />
        <Gauge
          k={t("cd.accounts")}
          v={s ? fmt.number(s.accounts_active) : "·"}
          s={s ? t("dash.privileged", { n: s.accounts_privileged }) : ""}
        />
        {canSessions && (
          <>
            <Gauge
              k={t("cd.online")}
              v={a ? fmt.number(a.open) : "·"}
              s={t("cd.seeSessions")}
              to="/admin/sessions"
            />
            <Gauge
              k={t("cd.today")}
              v={today ? fmt.number(today.connections) : "·"}
              s={
                yesterday ? t("cd.yesterday", { n: yesterday.connections }) : ""
              }
            />
            <Gauge
              k={t("cd.users")}
              v={a ? fmt.number(a.users) : "·"}
              s={t("cd.overPeriod")}
            />
          </>
        )}
        {s && s.assets_without_account > 0 && (
          <Gauge
            k={t("dash.noAccount")}
            v={fmt.number(s.assets_without_account)}
            s={t("dash.noAccountHint")}
            tone="bad"
          />
        )}
      </div>

      <div className="cd-row cd-row-2">
        <section className="pn">
          <div className="cd-ph">
            <h2>{t("cd.perDay")}</h2>
            <span className="r cd-legend">
              <i className="cd-sw" aria-hidden="true" />
              {t("cd.ok")}
              <i className="cd-sw f" aria-hidden="true" />
              {t("cd.failed")}
            </span>
          </div>
          {!canSessions ? (
            <p className="d">{t("cd.noSessionsPerm")}</p>
          ) : activity.isError ? (
            <ErrorLine error={activity.error} />
          ) : a ? (
            <PerDay days={a.days} />
          ) : (
            <p className="d">·</p>
          )}
        </section>
        <section className="pn">
          <div className="cd-ph">
            <h2>{t("cd.events")}</h2>
            {canAudit && (
              <Link className="r" to="/admin/audit">
                {t("cd.auditLog")}
              </Link>
            )}
          </div>
          {!canAudit && <p className="d">{t("dash.noAudit")}</p>}
          {events.isError && <ErrorLine error={events.error} />}
          {events.data?.items.length === 0 && (
            <p className="d">{t("dash.noEvents")}</p>
          )}
          <div className="cd-evs">
            {events.data?.items.map((ev) => {
              const d = describeEvent(ev);
              return (
                <div className="cd-ev" key={ev.envelope.id}>
                  <time className="f">{fmt.time(ev.envelope.time)}</time>
                  <span className={`st ${d.tone}`}>{d.tag}</span>
                  <span>{d.text}</span>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      <div className="cd-row cd-row-3">
        <section className="pn cd-flush">
          <div className="cd-ph">
            <h2>{t("cd.liveTitle")}</h2>
            {canSessions && (
              <Link className="r" to="/admin/sessions">
                {t("cd.all")}
              </Link>
            )}
          </div>
          {!canSessions ? (
            <p className="d">{t("cd.noSessionsPerm")}</p>
          ) : live.data?.items.length === 0 ? (
            <p className="d">{t("cd.noLive")}</p>
          ) : (
            <div className="cd-tw">
              <table>
                <thead>
                  <tr>
                    <th>{t("cd.user")}</th>
                    <th>{t("cd.asset")}</th>
                    <th>{t("cd.account")}</th>
                    <th className="num">{t("cd.duration")}</th>
                  </tr>
                </thead>
                <tbody>
                  {live.data?.items.map((c) => (
                    <tr key={c.id}>
                      <td>{c.username}</td>
                      <td>
                        <Link to={`/admin/sessions/${c.id}/recordings`}>
                          {c.asset_name}
                        </Link>
                      </td>
                      <td className="d">{c.account_username}</td>
                      <td className="num">
                        {since(c.started_at ?? c.authorized_at, now)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section className="pn">
          <div className="cd-ph">
            <h2>{t("cd.topAssets")}</h2>
          </div>
          {!canSessions ? (
            <p className="d">{t("cd.noSessionsPerm")}</p>
          ) : a && a.top_assets.length === 0 ? (
            <p className="d">{t("cd.noUse")}</p>
          ) : (
            <Bars
              rows={(a?.top_assets ?? []).map((x) => ({
                key: x.asset_id,
                label: x.asset_name,
                n: x.connections,
              }))}
            />
          )}
        </section>
        <section className="pn">
          <div className="cd-ph">
            <h2>{t("cd.byPlatform")}</h2>
          </div>
          {platformRows.length === 0 ? (
            <p className="d">
              {t("dash.empty")}{" "}
              <Link to="/admin/assets?new=1">{t("assets.new")} →</Link>
            </p>
          ) : (
            <Bars rows={platformRows} />
          )}
          {assets.data?.next_cursor && (
            <p className="f">{t("dash.first500")}</p>
          )}
        </section>
      </div>

      <section className="pn">
        <div className="cd-ph">
          <h2>{t("cd.controlPlane")}</h2>
        </div>
        <SystemStatus after={<UpdateInline />} />
      </section>
    </div>
  );
}
