// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useCallback, useEffect, useRef, useState } from 'react';
import { BrandBanner, BrandMark } from '../components/Brand';
import { LiveView, type LiveState } from '../components/LiveView';
import { ErrorLine } from '../components/ui';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { liveEndKey, liveRefusalKey } from '../lib/live';
import { claimGuestLink, createGuestTicket, guestState, type GuestState } from '../lib/shares';
import { currentMode } from '../lib/brand';
import { TERMINAL_THEMES, THEME_OF_MODE } from '../lib/themes';

// Guest links (ADR-0123). The link carries its secret in the fragment;
// the page keeps it, with the claim this browser receives, in the tab's
// sessionStorage only, and takes it out of the address bar. The guest
// waits until the user admits them, then watches (or types, when given
// control) through the gateway, as a member invitee does.

const STORE = 'bastionos.guest';

type Stored = { token: string; claim?: string };

function readStored(): Stored | null {
  try {
    const raw = sessionStorage.getItem(STORE);
    if (!raw) return null;
    const v = JSON.parse(raw) as Partial<Stored>;
    return typeof v.token === 'string' ? { token: v.token, ...(typeof v.claim === 'string' ? { claim: v.claim } : {}) } : null;
  } catch {
    return null;
  }
}

function writeStored(s: Stored) {
  try {
    sessionStorage.setItem(STORE, JSON.stringify(s));
  } catch {
    // Without storage, the link works in this page only.
  }
}

/** The token from the address bar, moved into the tab, or the one kept. */
function takeToken(): Stored | null {
  const hash = window.location.hash.replace(/^#/, '');
  const kept = readStored();
  if (hash !== '') {
    window.history.replaceState(null, '', window.location.pathname);
    if (kept?.token === hash) return kept;
    const s = { token: hash };
    writeStored(s);
    return s;
  }
  return kept;
}

const ENDED: Record<string, Key> = {
  share_revoked: 'guest.end.revoked',
  share_expired: 'guest.end.expired',
  connection_ended: 'guest.end.connection',
  guests_off: 'guest.end.off',
};

type Phase =
  | { kind: 'opening' }
  | { kind: 'missing' }
  | { kind: 'refused'; code: string }
  | { kind: 'error'; error: unknown }
  | { kind: 'ready'; state: GuestState };

/** The page a guest opens from their link: no account, no console. */
export function GuestPage() {
  const t = useT();
  const fmt = useDateFormat();
  const [link] = useState(takeToken);
  const [phase, setPhase] = useState<Phase>(() => (link ? { kind: 'opening' } : { kind: 'missing' }));
  const [ticket, setTicket] = useState<string | null>(null);
  const [view, setView] = useState<LiveState | null>(null);
  const [ticketError, setTicketError] = useState<unknown>(null);
  const claimRef = useRef(link?.claim ?? '');

  // Open the link: claim it, or come back with this tab's claim.
  useEffect(() => {
    if (!link) return;
    let gone = false;
    claimGuestLink(link.token, link.claim).then(
      (r) => {
        if (gone) return;
        if (r.claim) {
          claimRef.current = r.claim;
          writeStored({ token: link.token, claim: r.claim });
        }
        setPhase({ kind: 'ready', state: r.state });
      },
      (err: unknown) => {
        if (gone) return;
        if (err instanceof ApiError && (err.status === 404 || err.code === 'GUEST_LINK_USED')) setPhase({ kind: 'refused', code: err.code });
        else setPhase({ kind: 'error', error: err });
      },
    );
    return () => { gone = true; };
  }, [link]);

  const state = phase.kind === 'ready' ? phase.state : null;
  const status = state?.status;
  const watching = ticket !== null && (view === null || view.kind === 'connecting' || view.kind === 'watching');

  // Follow where the guest stands: admitted, control given or taken, ended.
  useEffect(() => {
    if (!link || status === undefined || status === 'ended') return;
    const ctl = new AbortController();
    const timer = window.setInterval(() => {
      guestState(link.token, claimRef.current, ctl.signal).then(
        (s) => { setPhase((p) => (p.kind === 'ready' ? { kind: 'ready', state: s } : p)); },
        (err: unknown) => {
          if (err instanceof ApiError && err.status === 404) setPhase({ kind: 'refused', code: err.code });
        },
      );
    }, watching ? 5000 : 2500);
    return () => { window.clearInterval(timer); ctl.abort(); };
  }, [link, status, watching]);

  const join = useCallback(() => {
    if (!link) return;
    setTicketError(null);
    createGuestTicket(link.token, claimRef.current).then(
      (tk) => { setView(null); setTicket(tk.ticket); },
      (err: unknown) => { setTicketError(err); },
    );
  }, [link]);

  // Admitted: join at once, the first time.
  const joinedOnce = useRef(false);
  useEffect(() => {
    if (status === 'admitted' && !joinedOnce.current) {
      joinedOnce.current = true;
      join();
    }
  }, [status, join]);

  const theme = TERMINAL_THEMES[0];
  const target = state ? `${state.account_username}@${state.asset_name}` : '';
  const access = view?.kind === 'watching' ? view.access : undefined;
  return (
    <div className="app">
      <BrandBanner />
      <header className="topbar simple">
        <span className="brand">
          <BrandMark theme={THEME_OF_MODE[currentMode()]} />
        </span>
        <span className="d">{t('guest.title')}</span>
        <span className="d end">{window.location.host}</span>
      </header>
      <main className="guest">
        {phase.kind === 'opening' && <p role="status">{t('guest.opening')}</p>}
        {phase.kind === 'missing' && <p className="callout bad" role="alert">{t('guest.missing')}</p>}
        {phase.kind === 'refused' && (
          <p className="callout bad" role="alert">
            {t(phase.code === 'GUEST_LINK_USED' ? 'guest.used' : 'guest.unknown')}
          </p>
        )}
        {phase.kind === 'error' && <ErrorLine error={phase.error} />}
        {state && (
          <>
            <div className="webterm-bar">
              <b>{t('guest.heading', { user: state.owner_username, target })}</b>
              {state.status === 'ended' ? null : access?.mode === 'control' ? (
                <span className="st st-amb">{t('share.youControl')}</span>
              ) : (
                <span className="st st-go">{t('share.youObserve')}</span>
              )}
              <span className="f">{t('guest.as', { name: state.guest_name, at: fmt.dateTime(state.expires_at) })}</span>
              {state.status === 'admitted' && !watching && (
                <button type="button" className="btn pri" onClick={join}>
                  {t('guest.rejoin')}
                </button>
              )}
            </div>
            {state.status === 'waiting' && (
              <p className="callout" role="status">
                {t('guest.waiting', { user: state.owner_username })}
              </p>
            )}
            {state.status === 'ended' && (
              <p className="callout" role="status">
                {t(ENDED[state.reason ?? ''] ?? 'guest.end.revoked')}
              </p>
            )}
            {ticketError !== null &&
              (ticketError instanceof ApiError ? (
                <p role="alert" className="callout bad">
                  {t(liveRefusalKey(ticketError.code))}
                </p>
              ) : (
                <ErrorLine error={ticketError} />
              ))}
            {state.status !== 'ended' && view?.kind === 'ended' && (
              <p role="status" className="callout">
                {t(liveEndKey(view.reason))}
              </p>
            )}
            {view?.kind === 'refused' && (
              <p role="alert" className="callout bad">
                {t(liveRefusalKey(view.code))}
              </p>
            )}
            {ticket !== null && theme && state.status !== 'ended' && (
              <LiveView
                key={ticket}
                ticket={ticket}
                kind="join"
                theme={theme}
                guest={{ name: t('guest.watermark', { name: state.guest_name }), watermark: state.watermark }}
                label={t('share.screen', { user: state.owner_username, target })}
                inputLabel={t('share.input', { target })}
                onState={setView}
              />
            )}
            <p className="f">{t('guest.note')}</p>
          </>
        )}
      </main>
    </div>
  );
}
