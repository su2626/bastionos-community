// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { decisionOf, useCommands, type Command } from '../lib/commands';
import { useConnection } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

const SOURCE: Record<Command['source'], Key> = {
  exec: 'cmd.src.exec',
  terminal: 'cmd.src.terminal',
  sql: 'cmd.src.sql',
  redis: 'cmd.src.redis',
  mongodb: 'cmd.src.mongodb',
  kubernetes: 'cmd.src.kubernetes',
};

/** The commands observed during one connection (EP-SSH-06). */
export function CommandsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { connectionId = '' } = useParams();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const conn = useConnection(orgId, connectionId);
  const [cursors, setCursors] = useState<string[]>([]);
  const page = useCommands(orgId, connectionId, cursors.at(-1));
  const items = page.data?.items ?? [];
  const next = page.data?.next_cursor;
  const c = conn.data;
  const target = c ? `${c.account_username}@${c.asset_name}` : '';

  return (
    <>
      <div className="head">
        <h1>{t('cmd.title')}</h1>
        <span className="d">
          {c ? t('rec.subtitle', { user: c.username, target, at: fmt.dateTime(c.started_at ?? c.authorized_at) }) : ''}
        </span>
      </div>
      <p className="pad">
        <Link to="/admin/sessions">← {t('rec.back')}</Link>
      </p>
      {conn.isError && <ErrorLine error={conn.error} />}
      {page.isError && <ErrorLine error={page.error} />}
      {page.isPending ? (
        <Loading />
      ) : items.length === 0 ? (
        <p className="d pad">{t('cmd.none')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('conn.started')}</th>
                <th>{t('cmd.command')}</th>
                <th>{t('cmd.source')}</th>
                <th className="num">{t('cmd.exit')}</th>
                <th>{t('rec.channel')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((x) => (
                <tr key={x.id}>
                  <td className="d">{fmt.dateTime(x.started_at)}</td>
                  <td className="cmd">
                    <code>{x.command}</code>
                    {x.redacted && <span className="tag" title={t('cmd.redactedHint')}>{t('cmd.redacted')}</span>}
                    {x.truncated && <span className="tag">{t('cmd.truncated')}</span>}
                    {x.broadcast && (
                      <Link className="tag cast-tag" title={t('hist.broadcastHint')} to={`/admin/commands?broadcast=${x.broadcast}`}>
                        {t('hist.broadcast')}
                      </Link>
                    )}
                    {x.policy && (
                      <span
                        className={`st ${decisionOf(x) === 'denied' ? 'st-red' : x.policy.action === 'alert' || x.policy.action === 'review' ? 'st-amb' : 'st-go'}`}
                        title={t('cmd.policyHint', { name: x.policy.name, version: x.policy.version })}
                      >
                        {t(`cmd.policy.${x.policy.action}`)}
                        {x.policy.action === 'review' && ` (${t(`cmd.review.${x.review_status ?? 'pending'}`)})`} · {x.policy.name}
                      </span>
                    )}
                  </td>
                  <td className="d">{t(SOURCE[x.source])}</td>
                  <td className="num">
                    {x.exit_status === undefined ? (
                      <span className="d">—</span>
                    ) : (
                      <span className={x.exit_status === 0 ? 'st st-go' : 'st st-red'}>{x.exit_status}</span>
                    )}
                  </td>
                  <td className="d">#{x.channel}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="keys">
        <span>{t('cmd.note')}</span>
        <span className="r">
          {t('keys.page', { n: cursors.length + 1 })}
          <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors(cursors.slice(0, -1)); }}>
            [ {t('keys.prev')}
          </button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors([...cursors, next]); }}>
            {t('keys.next')} ]
          </button>
        </span>
      </div>
    </>
  );
}
