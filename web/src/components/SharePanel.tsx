// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { ErrorLine } from './ui';
import { useDateFormat, useT } from '../lib/i18n';
import { MAX_SHARE_MINUTES, useShareActions, useShares, type ShareMode } from '../lib/shares';

/**
 * Sharing of one of the user's open connections (ADR-0037): invite a
 * member by username, observer by default; grant or take back control;
 * revoke. Shows who is watching now.
 */
export function SharePanel({ org, connection }: { org: string; connection: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const shares = useShares(org, connection);
  const { invite, setMode, revoke } = useShareActions(org, connection);
  const [username, setUsername] = useState('');
  const [mode, setModeChoice] = useState<ShareMode>('observe');
  const [minutes, setMinutes] = useState(60);
  const inForce = (shares.data?.items ?? []).filter((s) => s.in_force);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    invite.mutate(
      { username: username.trim(), mode, expires_in_minutes: minutes },
      { onSuccess: () => { setUsername(''); setModeChoice('observe'); } },
    );
  };
  const err = invite.error ?? setMode.error ?? revoke.error;
  return (
    <section className="share-panel" aria-label={t('share.panel')}>
      <form onSubmit={submit} aria-label={t('share.invite')} className="share-form">
        <label htmlFor={`share-user-${connection}`} className="d">
          {t('share.username')}
        </label>
        <input
          id={`share-user-${connection}`}
          className="box"
          required
          maxLength={128}
          autoComplete="off"
          spellCheck={false}
          placeholder={t('share.usernameHint')}
          value={username}
          onChange={(e) => { setUsername(e.target.value); }}
        />
        <span className="tabs" role="group" aria-label={t('share.mode')}>
          {(['observe', 'control'] as const).map((m) => (
            <button key={m} type="button" className={`tab${mode === m ? ' on' : ''}`} aria-pressed={mode === m} onClick={() => { setModeChoice(m); }}>
              {t(m === 'observe' ? 'share.observe' : 'share.control')}
            </button>
          ))}
        </span>
        <label className="d">
          {t('share.minutes')}{' '}
          <input
            type="number"
            className="box num-box"
            min={1}
            max={MAX_SHARE_MINUTES}
            value={minutes}
            onChange={(e) => { setMinutes(Math.min(MAX_SHARE_MINUTES, Math.max(1, Number(e.target.value) || 1))); }}
          />
        </label>
        <button className="btn pri" type="submit" disabled={invite.isPending || username.trim() === ''}>
          {t('share.send')}
        </button>
        <p className="f">{t('share.note')}</p>
      </form>
      {err && <ErrorLine error={err} />}
      {inForce.length === 0 ? (
        <p className="f">{t('share.none')}</p>
      ) : (
        <ul className="share-list" aria-label={t('share.list')}>
          {inForce.map((s) => (
            <li key={s.id}>
              <b>{s.username}</b>{' '}
              <span className={`st ${s.joined_at ? 'st-go' : 'st-off'}`}>{s.joined_at ? t('share.watching') : t('share.invited')}</span>{' '}
              <span className="tag">{t(s.mode === 'control' ? 'share.control' : 'share.observe')}</span>{' '}
              <span className="f">{t('share.until', { at: fmt.dateTime(s.expires_at) })}</span>
              <span className="share-acts">
                <button
                  type="button"
                  className="btn"
                  disabled={setMode.isPending}
                  aria-label={t(s.mode === 'control' ? 'share.takeBackFor' : 'share.grantFor', { user: s.username })}
                  onClick={() => { setMode.mutate({ id: s.id, mode: s.mode === 'control' ? 'observe' : 'control' }); }}
                >
                  {t(s.mode === 'control' ? 'share.takeBack' : 'share.grant')}
                </button>
                <button
                  type="button"
                  className="btn kill"
                  disabled={revoke.isPending}
                  aria-label={t('share.revokeFor', { user: s.username })}
                  onClick={() => { revoke.mutate(s.id); }}
                >
                  {t('share.revoke')}
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
