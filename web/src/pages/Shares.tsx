// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { LiveView, type LiveState } from '../components/LiveView';
import { SharePanel } from '../components/SharePanel';
import { ErrorLine, Loading } from '../components/ui';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import { liveEndKey, liveRefusalKey } from '../lib/live';
import { useSession } from '../lib/session';
import { createShareTicket, useMyConnections, useMyShares, type Share } from '../lib/shares';
import { TERMINAL_THEMES } from '../lib/themes';

/** An invitee's view of a shared connection. */
function Joined({ org, share, onLeave }: { org: string; share: Share; onLeave: () => void }) {
  const t = useT();
  const { session } = useSession();
  const theme = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  const [ticket, setTicket] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [refused, setRefused] = useState<unknown>(null);
  const [state, setState] = useState<LiveState | null>(null);
  const target = `${share.account_username}@${share.asset_name}`;
  const open = ticket !== null && (state === null || state.kind === 'connecting' || state.kind === 'watching');
  const join = () => {
    setAsking(true);
    setRefused(null);
    createShareTicket(org, share.id).then(
      (tk) => { setAsking(false); setState(null); setTicket(tk.ticket); },
      (err: unknown) => { setAsking(false); setRefused(err); },
    );
  };
  const access = state?.kind === 'watching' ? state.access : undefined;
  return (
    <section className="live" aria-label={t('share.joinedTitle', { user: share.owner_username, target })}>
      <div className="webterm-bar">
        <b>{t('share.joinedTitle', { user: share.owner_username, target })}</b>
        {state?.kind === 'watching' ? (
          access?.mode === 'control' ? (
            <span className="st st-amb">{t('share.youControl')}</span>
          ) : (
            <span className="st st-go">{t('share.youObserve')}</span>
          )
        ) : open ? (
          <span className="st st-off">{t('live.connecting')}</span>
        ) : null}
        {access?.refused && <span className="f">{t('share.controlRefused')}</span>}
        {!open && (
          <button type="button" className="btn pri" disabled={asking} onClick={join}>
            {t('share.join')}
          </button>
        )}
        <button type="button" className="btn" onClick={onLeave}>
          {t('share.leave')}
        </button>
      </div>
      {refused !== null &&
        (refused instanceof ApiError ? (
          <p role="alert" className="callout bad">
            {t(liveRefusalKey(refused.code))}
          </p>
        ) : (
          <ErrorLine error={refused} />
        ))}
      {state?.kind === 'ended' && (
        <p role="status" className="callout">
          {t(liveEndKey(state.reason))}
        </p>
      )}
      {state?.kind === 'refused' && (
        <p role="alert" className="callout bad">
          {t(liveRefusalKey(state.code))}
        </p>
      )}
      {ticket !== null && theme && (
        <LiveView
          ticket={ticket}
          kind="join"
          theme={theme}
          label={t('share.screen', { user: share.owner_username, target })}
          inputLabel={t('share.input', { target })}
          onState={setState}
        />
      )}
    </section>
  );
}

/**
 * Session sharing (ADR-0037): the invitations the user received, which
 * they join, and the user's own open connections, which they share.
 */
export function SharesPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const mine = useMyShares(orgId);
  const conns = useMyConnections(orgId);
  const [joined, setJoined] = useState<Share | null>(null);
  const [sharing, setSharing] = useState<string | null>(null);
  const ssh = (conns.data?.items ?? []).filter((c) => c.protocol === 'ssh' && c.status === 'active');

  return (
    <>
      <div className="head">
        <h1>{t('share.title')}</h1>
        <span className="d">{t('share.subtitle')}</span>
      </div>
      <div className="pad">
      {joined && <Joined key={joined.id} org={orgId} share={joined} onLeave={() => { setJoined(null); }} />}

      <h2 className="sec">{t('share.received')}</h2>
      {mine.isError && <ErrorLine error={mine.error} />}
      {mine.isPending ? (
        <Loading />
      ) : (mine.data?.items.length ?? 0) === 0 ? (
        <p className="d">{t('share.noneReceived')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('share.from')}</th>
                <th>{t('conn.target')}</th>
                <th>{t('share.mode')}</th>
                <th>{t('share.expires')}</th>
                <th className="num" />
              </tr>
            </thead>
            <tbody>
              {mine.data?.items.map((s) => (
                <tr key={s.id} className={joined?.id === s.id ? 'sel' : undefined}>
                  <td>{s.owner_username}</td>
                  <td>
                    {s.account_username}@{s.asset_name}
                  </td>
                  <td>
                    <span className="tag">{t(s.mode === 'control' ? 'share.control' : 'share.observe')}</span>
                  </td>
                  <td className="d">{fmt.dateTime(s.expires_at)}</td>
                  <td className="num">
                    <button
                      type="button"
                      className="btn pri"
                      aria-label={t('share.joinFor', { user: s.owner_username, target: `${s.account_username}@${s.asset_name}` })}
                      onClick={() => { setJoined(s); }}
                    >
                      {t('share.open')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2 className="sec">{t('share.mine')}</h2>
      {conns.isError && <ErrorLine error={conns.error} />}
      {conns.isPending ? (
        <Loading />
      ) : ssh.length === 0 ? (
        <p className="d">{t('share.noneOpen')}</p>
      ) : (
        <ul className="share-conns">
          {ssh.map((c) => (
            <li key={c.id}>
              <div>
                <b>
                  {c.account_username}@{c.asset_name}
                </b>{' '}
                <span className="d">{t('share.since', { at: fmt.dateTime(c.started_at ?? c.authorized_at) })}</span>{' '}
                <button
                  type="button"
                  className="btn"
                  aria-expanded={sharing === c.id}
                  aria-label={t('share.shareFor', { target: `${c.account_username}@${c.asset_name}` })}
                  onClick={() => { setSharing(sharing === c.id ? null : c.id); }}
                >
                  {t('share.share')}
                </button>
              </div>
              {sharing === c.id && <SharePanel org={orgId} connection={c.id} />}
            </li>
          ))}
        </ul>
      )}
      </div>
    </>
  );
}
