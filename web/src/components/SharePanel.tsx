// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { CopyButton, ErrorLine } from './ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import {
  DEFAULT_GUEST_MINUTES,
  MAX_GUEST_MINUTES,
  MAX_SHARE_MINUTES,
  MIN_GUEST_MINUTES,
  guestLink,
  useShareActions,
  useShares,
  type Share,
  type ShareMode,
} from '../lib/shares';

type Who = 'member' | 'guest';

/**
 * Sharing of one of the user's open connections: invite a member by
 * username (ADR-0037), or someone without an account by link (ADR-0123),
 * observer by default; admit a guest who opened their link; grant or
 * take back control; revoke. Shows who is watching now.
 */
export function SharePanel({ org, connection }: { org: string; connection: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const { orgs } = useSession();
  const guests = orgs.find((o) => o.id === org)?.guest_shares ?? 'control';
  const shares = useShares(org, connection);
  const { invite, setMode, revoke, inviteGuest, admit } = useShareActions(org, connection);
  const [who, setWho] = useState<Who>('member');
  const [username, setUsername] = useState('');
  const [guestName, setGuestName] = useState('');
  const [mode, setModeChoice] = useState<ShareMode>('observe');
  const [minutes, setMinutes] = useState(60);
  const [guestMinutes, setGuestMinutes] = useState(DEFAULT_GUEST_MINUTES);
  // The link is shown once, right after it was made: it is never stored.
  const [link, setLink] = useState<{ name: string; url: string } | null>(null);
  const inForce = (shares.data?.items ?? []).filter((s) => s.in_force);
  const guestControl = guests === 'control';
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (who === 'member') {
      invite.mutate(
        { username: username.trim(), mode, expires_in_minutes: minutes },
        { onSuccess: () => { setUsername(''); setModeChoice('observe'); } },
      );
      return;
    }
    inviteGuest.mutate(
      { name: guestName.trim(), mode: guestControl ? mode : 'observe', expires_in_minutes: guestMinutes },
      {
        onSuccess: (r) => {
          setLink({ name: r.share.username, url: guestLink(r.token) });
          setGuestName('');
          setModeChoice('observe');
        },
      },
    );
  };
  const err = invite.error ?? inviteGuest.error ?? setMode.error ?? revoke.error ?? admit.error;
  const modes: ShareMode[] = who === 'guest' && !guestControl ? ['observe'] : ['observe', 'control'];
  return (
    <section className="share-panel" aria-label={t('share.panel')}>
      {guests !== 'off' && (
        <span className="tabs" role="group" aria-label={t('share.who')}>
          {(['member', 'guest'] as const).map((w) => (
            <button key={w} type="button" className={`tab${who === w ? ' on' : ''}`} aria-pressed={who === w} onClick={() => { setWho(w); }}>
              {t(w === 'member' ? 'share.whoMember' : 'share.whoGuest')}
            </button>
          ))}
        </span>
      )}
      <form onSubmit={submit} aria-label={t(who === 'member' ? 'share.invite' : 'share.inviteGuest')} className="share-form">
        {who === 'member' ? (
          <>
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
          </>
        ) : (
          <>
            <label htmlFor={`share-guest-${connection}`} className="d">
              {t('share.guestName')}
            </label>
            <input
              id={`share-guest-${connection}`}
              className="box"
              required
              maxLength={64}
              autoComplete="off"
              placeholder={t('share.guestNameHint')}
              value={guestName}
              onChange={(e) => { setGuestName(e.target.value); }}
            />
          </>
        )}
        <span className="tabs" role="group" aria-label={t('share.mode')}>
          {modes.map((m) => (
            <button key={m} type="button" className={`tab${mode === m ? ' on' : ''}`} aria-pressed={mode === m} onClick={() => { setModeChoice(m); }}>
              {t(m === 'observe' ? 'share.observe' : 'share.control')}
            </button>
          ))}
        </span>
        {who === 'member' ? (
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
        ) : (
          <label className="d">
            {t('share.minutes')}{' '}
            <input
              type="number"
              className="box num-box"
              min={MIN_GUEST_MINUTES}
              max={MAX_GUEST_MINUTES}
              value={guestMinutes}
              onChange={(e) => {
                setGuestMinutes(Math.min(MAX_GUEST_MINUTES, Math.max(MIN_GUEST_MINUTES, Number(e.target.value) || MIN_GUEST_MINUTES)));
              }}
            />
          </label>
        )}
        {who === 'member' ? (
          <button className="btn pri" type="submit" disabled={invite.isPending || username.trim() === ''}>
            {t('share.send')}
          </button>
        ) : (
          <button className="btn pri" type="submit" disabled={inviteGuest.isPending || guestName.trim() === ''}>
            {t('share.makeLink')}
          </button>
        )}
        <p className="f">{t(who === 'member' ? 'share.note' : guestControl ? 'share.guestNote' : 'share.guestNoteObserve')}</p>
      </form>
      {link && (
        <div className="callout share-link" role="status">
          <p>{t('share.linkFor', { name: link.name })}</p>
          <code className="mono">{link.url}</code>{' '}
          <CopyButton text={link.url} label={t('share.copyLink')} />{' '}
          <button type="button" className="btn" onClick={() => { setLink(null); }}>
            {t('share.linkHide')}
          </button>
          <p className="f">{t('share.linkOnce')}</p>
        </div>
      )}
      {err && <ErrorLine error={err} />}
      {inForce.length === 0 ? (
        <p className="f">{t('share.none')}</p>
      ) : (
        <ul className="share-list" aria-label={t('share.list')}>
          {inForce.map((s) => (
            <ShareRow
              key={s.id}
              share={s}
              until={fmt.dateTime(s.expires_at)}
              openedAt={s.guest_opened_at ? fmt.time(s.guest_opened_at) : ''}
              guestControl={guestControl}
              busy={setMode.isPending || revoke.isPending || admit.isPending}
              onMode={(m) => { setMode.mutate({ id: s.id, mode: m }); }}
              onRevoke={() => { revoke.mutate(s.id); }}
              onAdmit={() => { admit.mutate(s.id); }}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

/** One invitation in force: a member's, or a guest's with its lobby. */
function ShareRow({
  share: s,
  until,
  openedAt,
  guestControl,
  busy,
  onMode,
  onRevoke,
  onAdmit,
}: {
  share: Share;
  until: string;
  openedAt: string;
  guestControl: boolean;
  busy: boolean;
  onMode: (m: ShareMode) => void;
  onRevoke: () => void;
  onAdmit: () => void;
}) {
  const t = useT();
  const guest = s.guest === true;
  const waiting = guest && s.guest_opened_at !== undefined && s.guest_admitted_at === undefined;
  let status: { cls: string; text: string };
  if (s.joined_at) status = { cls: 'st-go', text: t('share.watching') };
  else if (!guest) status = { cls: 'st-off', text: t('share.invited') };
  else if (s.guest_opened_at === undefined) status = { cls: 'st-off', text: t('share.linkNotOpened') };
  else if (waiting) status = { cls: 'st-amb', text: t('share.guestWaiting') };
  else status = { cls: 'st-off', text: t('share.guestAdmitted') };
  const canControl = !guest || guestControl;
  return (
    <li>
      <b>{s.username}</b>
      {guest && <span className="tag">{t('share.guestTag')}</span>}{' '}
      <span className={`st ${status.cls}`}>{status.text}</span>{' '}
      <span className="tag">{t(s.mode === 'control' ? 'share.control' : 'share.observe')}</span>{' '}
      <span className="f">{t('share.until', { at: until })}</span>
      {guest && s.guest_opened_at && (
        <span className="f">{t('share.openedFrom', { at: openedAt, address: s.guest_address ?? '?' })}</span>
      )}
      <span className="share-acts">
        {waiting && (
          <button type="button" className="btn pri" disabled={busy} aria-label={t('share.admitFor', { user: s.username })} onClick={onAdmit}>
            {t('share.admit')}
          </button>
        )}
        {canControl && (
          <button
            type="button"
            className="btn"
            disabled={busy}
            aria-label={t(s.mode === 'control' ? 'share.takeBackFor' : 'share.grantFor', { user: s.username })}
            onClick={() => { onMode(s.mode === 'control' ? 'observe' : 'control'); }}
          >
            {t(s.mode === 'control' ? 'share.takeBack' : 'share.grant')}
          </button>
        )}
        <button type="button" className="btn kill" disabled={busy} aria-label={t('share.revokeFor', { user: s.username })} onClick={onRevoke}>
          {t(waiting ? 'share.refuse' : guest ? 'share.cut' : 'share.revoke')}
        </button>
      </span>
    </li>
  );
}
