// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link, useParams } from 'react-router';
import { LiveView, type LiveState } from '../components/LiveView';
import { ErrorLine, Loading } from '../components/ui';
import { isOpen, useConnection } from '../lib/connections';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import { createMonitorTicket, liveEndKey, liveRefusalKey, MAX_MONITOR_REASON } from '../lib/live';
import { useSession } from '../lib/session';
import { TERMINAL_THEMES } from '../lib/themes';

/**
 * Live view of an open SSH connection (ADR-0036): the administrator gives
 * a reason, then watches what the user's terminal shows, read-only. The
 * start and the end of the view are audited with the reason.
 */
export function LivePage() {
  const t = useT();
  const fmt = useDateFormat();
  const { connectionId = '' } = useParams();
  const { org, session } = useSession();
  const orgId = org?.id ?? '';
  const conn = useConnection(orgId, connectionId);
  const [reason, setReason] = useState('');
  const [ticket, setTicket] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [refused, setRefused] = useState<unknown>(null);
  const [state, setState] = useState<LiveState | null>(null);
  const theme = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  const c = conn.data;
  const target = c ? `${c.account_username}@${c.asset_name}` : '';
  const watching = ticket !== null && (state === null || state.kind === 'connecting' || state.kind === 'watching');

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!c || asking) return;
    setAsking(true);
    setRefused(null);
    createMonitorTicket(orgId, c.id, reason.trim()).then(
      (tk) => {
        setAsking(false);
        setState(null);
        setTicket(tk.ticket);
      },
      (err: unknown) => {
        setAsking(false);
        setRefused(err);
      },
    );
  };
  const stop = () => {
    setTicket(null);
    setState(null);
  };

  return (
    <>
      <div className="head">
        <h1>{t('live.title')}</h1>
        <span className="d">{c ? t('live.subtitle', { user: c.username, target, at: fmt.dateTime(c.started_at ?? c.authorized_at) }) : ''}</span>
      </div>
      <p className="pad">
        <Link to="/admin/sessions">← {t('rec.back')}</Link>
      </p>
      {conn.isError && <ErrorLine error={conn.error} />}
      {conn.isPending ? (
        <Loading />
      ) : !c ? null : c.protocol !== 'ssh' || (!isOpen(c) && !ticket) ? (
        <p className="d pad">{t('live.notOpen')}</p>
      ) : (
        <div className="pad live">
          {!watching && (
            <form onSubmit={submit} aria-label={t('live.ask')} className="form">
              <label htmlFor="live-reason" className="d">
                {t('conn.reason')}
              </label>
              <input
                id="live-reason"
                className="box"
                required
                autoFocus
                maxLength={MAX_MONITOR_REASON}
                placeholder={t('live.reasonHint')}
                value={reason}
                onChange={(e) => { setReason(e.target.value); }}
              />
              {refused !== null && (
                <div className="full">
                  {refused instanceof ApiError && ['CONNECTION_ENDED', 'FORBIDDEN'].includes(refused.code) ? (
                    <p role="alert" className="callout bad">
                      {t(liveRefusalKey(refused.code))}
                    </p>
                  ) : (
                    <ErrorLine error={refused} />
                  )}
                </div>
              )}
              {state?.kind === 'ended' && (
                <p role="status" className="full callout">
                  {t(liveEndKey(state.reason))}
                </p>
              )}
              {state?.kind === 'refused' && (
                <p role="alert" className="full callout bad">
                  {t(liveRefusalKey(state.code))}
                </p>
              )}
              <div className="full actions">
                <button className="btn" type="submit" disabled={asking || reason.trim() === ''}>
                  {t('live.start')} ↵
                </button>
                <span className="f">{t('live.note')}</span>
              </div>
            </form>
          )}
          {ticket !== null && theme && (
            <>
              <div className="webterm-bar">
                {state?.kind === 'watching' ? (
                  <span className="st st-go">{t('live.watching', { channel: state.channel, cols: state.cols, rows: state.rows })}</span>
                ) : state === null || state.kind === 'connecting' ? (
                  <span className="st st-off">{t('live.connecting')}</span>
                ) : (
                  <span className="st st-off">{t('live.stopped')}</span>
                )}
                <span className="tag">{t('live.readOnly')}</span>
                {watching && (
                  <button type="button" className="btn" onClick={stop}>
                    {t('live.stop')}
                  </button>
                )}
              </div>
              <LiveView ticket={ticket} theme={theme} label={t('live.screen', { user: c.username, target })} onState={setState} />
            </>
          )}
        </div>
      )}
    </>
  );
}
