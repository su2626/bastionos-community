// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState, type SyntheticEvent } from 'react';
import { useT } from '../lib/i18n';
import { groupSecret, useAdoptSession, useBeginTOTP, useConfirmTOTP } from '../lib/mfa';
import { browserRefusal } from '../lib/webauthn';
import { ErrorLine } from './ui';

/** A one-line form asking for a code; the field is cleared after each try. */
export function CodeForm({
  label,
  submit,
  pending,
  error,
  recovery = false,
  onSubmit,
  danger = false,
}: {
  label: string;
  submit: string;
  pending: boolean;
  error: unknown;
  /** Whether a recovery code is accepted too (longer, with dashes). */
  recovery?: boolean;
  onSubmit: (code: string) => void;
  danger?: boolean;
}) {
  const t = useT();
  const id = useId();
  const [code, setCode] = useState('');
  const send = (e: SyntheticEvent) => {
    e.preventDefault();
    const c = code.trim();
    if (!c) return;
    onSubmit(c);
    setCode('');
  };
  return (
    <form className="code-form" onSubmit={send}>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <input
        id={id}
        className="in code"
        name="code"
        autoComplete="one-time-code"
        inputMode={recovery ? 'text' : 'numeric'}
        autoCapitalize="none"
        spellCheck={false}
        maxLength={32}
        required
        value={code}
        onChange={(e) => {
          setCode(e.target.value);
        }}
      />
      <button className={`btn ${danger ? 'kill' : 'pri'}`} type="submit" disabled={pending}>
        {pending ? t('login.checking') : submit} ↵
      </button>
      {recovery && <span className="d hint">{t('mfa.recoveryHint')}</span>}
      {error !== null && error !== undefined && (
        <div className="full">
          <ErrorLine error={error} />
        </div>
      )}
    </form>
  );
}

/** Recovery codes, shown once: the user keeps them before going on. */
export function RecoveryCodes({ codes, onDone }: { codes: readonly string[]; onDone?: () => void }) {
  const t = useT();
  const file = `data:text/plain;charset=utf-8,${encodeURIComponent(`BastionOS\n${codes.join('\n')}\n`)}`;
  return (
    <div className="recovery" role="region" aria-label={t('mfa.codesTitle')}>
      <p className="callout">{t('mfa.codesOnce')}</p>
      <ol className="codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <div className="actions">
        <a className="btn" href={file} download="bastionos-recovery-codes.txt">
          {t('mfa.download')}
        </a>
        {onDone && (
          <button type="button" className="btn pri" onClick={onDone}>
            {t('mfa.saved')} ↵
          </button>
        )}
      </div>
    </div>
  );
}

/**
 * Sets up an authenticator app: QR code (or the secret, typed), then the
 * first code. onCodes receives the recovery codes once the app is confirmed.
 */
export function TOTPSetup({ signingIn, onCodes }: { signingIn: boolean; onCodes: (codes: string[]) => void }) {
  const t = useT();
  const begin = useBeginTOTP();
  const confirm = useConfirmTOTP();
  const adopt = useAdoptSession();
  const e = begin.data;
  if (!e) {
    return (
      <div className="totp-setup">
        <p>{t('mfa.setupIntro')}</p>
        {begin.isError && <ErrorLine error={begin.error} />}
        <div className="actions">
          <button
            type="button"
            className="btn pri"
            disabled={begin.isPending}
            onClick={() => {
              begin.mutate();
            }}
          >
            {t('mfa.setup')} ↵
          </button>
        </div>
      </div>
    );
  }
  return (
    <div className="totp-setup">
      <ol className="steps">
        <li>{t('mfa.scan')}</li>
        <li>{t('mfa.typeCode')}</li>
      </ol>
      <div className="qr-row">
        <img className="qr" src={`data:image/png;base64,${e.qr_png}`} alt={t('mfa.qrAlt')} width={180} height={180} />
        <div className="secret">
          <span className="d">{t('mfa.secret')}</span>
          <code aria-label={t('mfa.secret')}>{groupSecret(e.secret)}</code>
          <span className="d">{t('mfa.params')}</span>
        </div>
      </div>
      <CodeForm
        label={t('mfa.firstCode')}
        submit={t('mfa.confirm')}
        pending={confirm.isPending}
        error={confirm.error}
        onSubmit={(code) => {
          confirm.mutate(code, {
            onSuccess: (r) => {
              onCodes(r.recovery_codes);
              adopt(r.session, signingIn);
            },
          });
        }}
      />
    </div>
  );
}

/** The error of a security key step: the browser's refusals are explained. */
export function KeyError({ error }: { error: unknown }) {
  const t = useT();
  if (error === null || error === undefined) return null;
  const refusal = browserRefusal(error);
  if (refusal) {
    return (
      <p role="alert" className="callout bad">
        {t(refusal === 'cancelled' ? 'mfa.keyCancelled' : 'mfa.keyExists')}
      </p>
    );
  }
  return <ErrorLine error={error} />;
}
