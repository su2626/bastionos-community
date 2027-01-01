// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ApiError, minutesLeft } from '../lib/http';
import { useT } from '../lib/i18n';
import { Icon, IconBtn } from './Icon';
import type { IconId } from './icons';
import { editionKey } from '../lib/license';

export function Gauge({ icon, k, v, s, tone, to }: { icon?: IconId; k: string; v: ReactNode; s?: ReactNode; tone?: 'go' | 'bad' | 'hi'; to?: string }) {
  const body = (
    <>
      <div className="k">
        {icon && <Icon id={icon} />}
        {k}
      </div>
      <div className={`v${tone ? ` ${tone}` : ''}`}>{v}</div>
      {s !== undefined && <div className="s">{s}</div>}
    </>
  );
  return to ? (
    <Link className="g" to={to}>
      {body}
    </Link>
  ) : (
    <div className="g">{body}</div>
  );
}

/** A bar drawn with block characters: value out of max, width characters. */
export function Meter({ value, max, width = 20, label }: { value: number; max: number; width?: number; label?: string }) {
  const full = max > 0 ? Math.round((value / max) * width) : 0;
  return (
    <span className="meter" role="img" aria-label={label ?? `${String(value)} / ${String(max)}`}>
      {'█'.repeat(full)}
      <span className="e">{'█'.repeat(width - full)}</span>
    </span>
  );
}

export function StatusLabel({ status }: { status: string }) {
  const t = useT();
  return status === 'active' ? (
    <span className="st st-go">{t('status.active')}</span>
  ) : (
    <span className="st st-off">{t('status.disabled')}</span>
  );
}

/** The message of a failed request; problem codes known to the UI are translated. */
/** The state of an asset or an account before its name: green when active, red when disabled. */
export function StateDot({ status }: { status: string }) {
  const t = useT();
  const on = status === 'active';
  const label = t(on ? 'status.active' : 'status.disabled');
  return <span className={`sdot${on ? '' : ' off'}`} role="img" aria-label={label} title={label} />;
}

export function ErrorLine({ error }: { error: unknown }) {
  const t = useT();
  let text = t('common.error');
  if (error instanceof ApiError && error.code === 'EDITION_REQUIRED') {
    text = t('error.editionRequired', { edition: t(editionKey(error.edition)) });
  } else if (error instanceof ApiError && error.code === 'RATE_LIMITED' && minutesLeft(error) > 1) {
    text = t('login.rateLimitedMinutes', { n: minutesLeft(error) });
  } else if (error instanceof ApiError) {
    const known: Record<string, Parameters<typeof t>[0]> = {
      FORBIDDEN: 'error.forbidden',
      NOT_FOUND: 'error.notFound',
      REQUEST_CHANGED: 'areq.changed',
      ADJUSTMENT_CHANGES_PATH: 'areq.changesPath',
      VALIDATION_FAILED: 'error.invalid',
      ASSET_NAME_TAKEN: 'error.assetTaken',
      ACCOUNT_TAKEN: 'error.accountTaken',
      SECRETS_UNAVAILABLE: 'error.secretsUnavailable',
      ACCOUNT_HAS_SECRET: 'error.accountHasSecret',
      ROTATION_IN_PROGRESS: 'error.rotationInProgress',
      NOT_ROTATABLE: 'error.notRotatable',
      ROTATION_STATE: 'error.rotationState',
      SCHEDULE_NAME_TAKEN: 'error.scheduleTaken',
      SCHEDULE_DISABLED: 'error.scheduleDisabled',
      SOURCE_NAME_TAKEN: 'error.sourceTaken',
      CREDENTIAL_REQUIRED: 'error.credentialRequired',
      SOURCE_DISABLED: 'error.sourceDisabled',
      SYNC_RUNNING: 'error.syncRunning',
      POLICY_NAME_TAKEN: 'error.policyTaken',
      INVALID_CODE: 'error.invalidCode',
      RATE_LIMITED: 'login.rateLimited',
      UNAVAILABLE: 'error.unavailable',
      MFA_ALREADY_ENROLLED: 'error.mfaEnrolled',
      MFA_NOT_ENROLLING: 'error.mfaNotEnrolling',
      MFA_NOT_ENROLLED: 'error.mfaNotEnrolled',
      MFA_SEED_UNREADABLE: 'error.mfaSeedUnreadable',
      MFA_REQUIRED: 'error.mfaRequired',
      WEBAUTHN_OFF: 'error.webauthnOff',
      NO_SECURITY_KEY: 'error.noSecurityKey',
      NO_CEREMONY: 'error.noCeremony',
      TOO_MANY_KEYS: 'error.tooManyKeys',
      SECURITY_KEY_EXISTS: 'error.securityKeyExists',
      KEY_REFUSED: 'error.keyRefused',
      SECURITY_KEY_REQUIRED: 'error.securityKeyRequired',
      INVALID_NAME: 'error.invalidName',
      PRIVATE_KEY_GIVEN: 'error.privateKeyGiven',
      INVALID_SSH_KEY: 'error.invalidSshKey',
      DUPLICATE_SSH_KEY: 'error.duplicateSshKey',
      TOO_MANY_SSH_KEYS: 'error.tooManySshKeys',
      CSRF_FAILED: 'error.session',
      UNAUTHENTICATED: 'error.session',
      CONNECTION_ENDED: 'error.connectionEnded',
      RECORDING_UNAVAILABLE: 'error.recordingUnavailable',
      RECORDING_CORRUPT: 'error.recordingCorrupt',
      ASSET_HAS_OPEN_SESSIONS: 'error.assetOpen',
      ASSET_IS_JUMP_HOST: 'error.assetJump',
      ASSET_NOT_DISABLED: 'assets.del.active',
      DELETION_ALREADY_REQUESTED: 'error.deletionRequested',
      REQUEST_DECIDED: 'error.requestDecided',
      HISTORY_ERASE_REQUIRED: 'assets.del.eraseRight',
      ACCOUNT_IN_USE: 'error.accountInUse',
      NODE_NOT_EMPTY: 'error.nodeNotEmpty',
      NODE_NAME_TAKEN: 'error.nodeTaken',
      ZONE_NAME_TAKEN: 'error.zoneTaken',
      ZONE_NOT_EMPTY: 'error.zoneNotEmpty',
      JUMP_INVALID: 'error.jumpInvalid',
      CONNECTOR_NAME_TAKEN: 'error.connectorTaken',
      CONNECTOR_IN_USE: 'error.connectorInUse',
      RELAY_NAME_TAKEN: 'error.relayTaken',
      RELAY_KEY_TAKEN: 'error.relayKeyTaken',
      AUDIT_DESTINATION_NAME_TAKEN: 'error.auditDestinationTaken',
      RELAY_IN_USE: 'error.relayInUse',
      RELAY_REFUSED: 'error.relayRefused',
      USERNAME_TAKEN: 'error.usernameTaken',
      GROUP_NAME_TAKEN: 'error.groupTaken',
      PASSWORD_REJECTED: 'error.passwordRejected',
      LAST_ADMIN: 'error.lastAdmin',
      DIRECTORY_BUSY: 'error.directoryBusy',
      MEMBER_EXTERNAL: 'error.memberExternal',
      MEMBER_HOLDS_ROLE: 'error.memberHoldsRole',
      TEMPLATE_NAME_TAKEN: 'error.templateTaken',
      TEMPLATE_IN_USE: 'error.templateInUse',
      TEMPLATE_DISABLED: 'error.templateDisabled',
      IDENTITY_PROVIDER_IN_USE: 'error.providerInUse',
      IDENTITY_PROVIDER_NAME_TAKEN: 'error.providerTaken',
      IDENTITY_PROVIDER_ISSUER_LOCKED: 'error.providerIssuerLocked',
      ACCESS_DENIED: 'error.accessDenied',
      ASSET_FROZEN: 'error.assetFrozen',
      NOT_A_DATABASE: 'error.notDatabase',
      FROZEN: 'error.frozen',
      ALREADY_FROZEN: 'error.alreadyFrozen',
      LIFTED: 'error.lifted',
      INVALID_KEY: 'error.invalidKey',
      NOT_KEY_HOLDER: 'error.notKeyHolder',
      KEY_EXISTS: 'error.keyExists',
      NOTHING_PENDING: 'error.nothingPending',
      NO_QUORUM: 'error.noQuorum',
      ALREADY_LINKED: 'error.alreadyLinked',
      TOO_MANY_LINKS: 'error.tooManyLinks',
      LOCKOUT: 'error.lockout',
      STALE: 'error.stale',
      REVIEW_DECIDED: 'error.reviewDecided',
      SIGN_IN_APPROVAL_REQUIRED: 'error.signInApproval',
      CONFIRMATION_REQUIRED: 'error.confirmationRequired',
    };
    const key = known[error.code];
    text = key ? t(key) : `${error.message} (${error.code})`;
    if ((error.code === 'VALIDATION_FAILED' || error.code === 'PASSWORD_REJECTED') && error.detail) text += ` ${error.detail}`;
  }
  return (
    <p role="alert" className="callout bad">
      {text}
    </p>
  );
}

export function Loading() {
  const t = useT();
  return (
    <p className="d pad" role="status">
      {t('common.loading')} <span className="cur" />
    </p>
  );
}

/**
 * A delete button that asks once more: the first click arms it, the second
 * deletes. Accounts with a history refuse (ACCOUNT_IN_USE) and say so.
 */
export function DeleteButton({ label, confirm, busy, icon, onDelete }: { label: string; confirm: string; busy: boolean; /** A symbol instead of the word, in a line of a list; the question is still asked in words. */ icon?: IconId; onDelete: () => void }) {
  const [armed, setArmed] = useState(false);
  return (
    <button
      type="button"
      className={icon && !armed ? 'ib kill' : 'btn kill'}
      {...(icon && !armed ? { title: label, 'aria-label': label } : {})}
      disabled={busy}
      onBlur={() => { setArmed(false); }}
      onClick={() => {
        if (!armed) {
          setArmed(true);
          return;
        }
        setArmed(false);
        onDelete();
      }}
    >
      {armed ? confirm : icon ? <Icon id={icon} /> : label}
    </button>
  );
}

/** Copies text, saying so for a moment; the text stays shown when the page may not use the clipboard. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const t = useT();
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn"
      aria-label={label}
      onClick={() => {
        if (!('clipboard' in navigator)) return;
        void navigator.clipboard.writeText(text).then(
          () => {
            setDone(true);
            setTimeout(() => { setDone(false); }, 1500);
          },
          () => undefined,
        );
      }}
    >
      {done ? t('db.copied') : t('db.copy')}
    </button>
  );
}

/**
 * A « more » button that opens a short list of secondary actions, so that a
 * page head keeps one main button. It closes on a choice, Escape or a click
 * elsewhere.
 */
export function MoreMenu({ items }: { items: { label: string; onClick: () => void; disabled?: boolean; pressed?: boolean }[] }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', away);
    return () => { document.removeEventListener('mousedown', away); };
  }, [open]);
  return (
    <span className="more" ref={ref} onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}>
      <button type="button" className="btn" aria-haspopup="menu" aria-expanded={open} onClick={() => { setOpen(!open); }}>
        {t('common.more')} ▾
      </button>
      {open && (
        <span className="more-list" role="menu">
          {items.map((it) => (
            <button
              key={it.label}
              type="button"
              role="menuitem"
              className={it.pressed ? 'on' : undefined}
              disabled={it.disabled}
              onClick={() => { setOpen(false); it.onClick(); }}
            >
              {it.label}
            </button>
          ))}
        </span>
      )}
    </span>
  );
}

/** Under a long list: a note, the page shown and the way to the others. */
export function Pager({ page, note, onPrev, onNext }: { page: number; note?: ReactNode; onPrev?: (() => void) | undefined; onNext?: (() => void) | undefined }) {
  const t = useT();
  return (
    <div className="pager">
      {note && <span className="f">{note}</span>}
      {(onPrev ?? onNext) && (
        <span className="r">
          {t('keys.page', { n: page })}
          <IconBtn id="left" label={t('keys.prev')} disabled={!onPrev} onClick={onPrev} />
          <IconBtn id="right" label={t('keys.next')} disabled={!onNext} onClick={onNext} />
        </span>
      )}
    </div>
  );
}
