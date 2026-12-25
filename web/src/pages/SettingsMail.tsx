// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Info } from '../components/Info';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useSendSmtpTest, useSetSmtpSettings, useSmtpSettings, validAddress, type SmtpSettings } from '../lib/mail';
import { useSession } from '../lib/session';

/*
 * The SMTP relay of the installation (ADR-0157): every e-mail of
 * BastionOS goes through it, always encrypted. Who is told of what is
 * chosen per organization, in Console > Notifications.
 */

type Security = SmtpSettings['security'];

function Form({ settings, editable }: { settings: SmtpSettings; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const save = useSetSmtpSettings();
  const [enabled, setEnabled] = useState(settings.enabled);
  const [host, setHost] = useState(settings.host);
  const [port, setPort] = useState(String(settings.port));
  const [security, setSecurity] = useState<Security>(settings.security);
  const [username, setUsername] = useState(settings.username);
  const [password, setPassword] = useState('');
  const [clearPassword, setClearPassword] = useState(false);
  const [from, setFrom] = useState(settings.from_address);
  const [fromName, setFromName] = useState(settings.from_name);
  const [language, setLanguage] = useState(settings.language);

  const portN = Number(port);
  const portOk = Number.isInteger(portN) && portN >= 1 && portN <= 65535;
  const fromOk = from === '' || validAddress(from);
  const hostOk = !/[\s/@]/.test(host);
  // The stored password serves only the relay and the user it was typed for.
  const sameRelay =
    host.trim() === settings.host && portN === settings.port && security === settings.security && username.trim() === settings.username;
  const kept = settings.has_password && !clearPassword && sameRelay;
  const hasPassword = kept || password !== '';
  const valid = portOk && fromOk && hostOk && (!enabled || (host !== '' && from !== '')) && (username === '' || hasPassword);

  const pickSecurity = (s: Security) => {
    setSecurity(s);
    // The usual port of each, unless another was typed.
    if (s === 'tls' && port === '587') setPort('465');
    if (s === 'starttls' && port === '465') setPort('587');
  };

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    save.mutate(
      {
        enabled,
        host: host.trim(),
        port: portN,
        security,
        username: username.trim(),
        ...(password !== '' ? { password } : clearPassword ? { password: '' } : {}),
        from_address: from.trim(),
        from_name: fromName.trim(),
        language,
      },
      {
        onSuccess: () => {
          setPassword('');
          setClearPassword(false);
        },
      },
    );
  };

  return (
    <form aria-label={t('mail.title')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('mail.title')}</b> <Info text={t('mail.info')} />
      </div>
      {settings.failing_since && settings.last_error && (
        <p className="callout bad" role="alert">
          {t('mail.failing', { at: fmt.dateTime(settings.failing_since), error: settings.last_error })}
        </p>
      )}
      <label className="check">
        <input type="checkbox" checked={enabled} disabled={!editable} onChange={(e) => { setEnabled(e.target.checked); }} /> {t('mail.enable')}
      </label>
      <div>
        <div className="field">
          <label htmlFor="smtp-host" className="d">{t('mail.host')}</label>
          <input id="smtp-host" className="box" value={host} maxLength={253} disabled={!editable} placeholder="smtp.corp.example"
            aria-invalid={!hostOk} onChange={(e) => { setHost(e.target.value); }} />
        </div>
        <div className="field">
          <label htmlFor="smtp-port" className="d">{t('mail.port')}</label>
          <input id="smtp-port" className="box" inputMode="numeric" value={port} disabled={!editable} aria-invalid={!portOk}
            onChange={(e) => { setPort(e.target.value); }} />
        </div>
        <div className="field">
          <label htmlFor="smtp-security" className="d">{t('mail.security')}</label>
          <select id="smtp-security" className="box" value={security} disabled={!editable}
            onChange={(e) => { pickSecurity(e.target.value as Security); }}>
            <option value="starttls">{t('mail.security.starttls')}</option>
            <option value="tls">{t('mail.security.tls')}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="smtp-language" className="d">{t('mail.language')}</label>
          <select id="smtp-language" className="box" value={language} disabled={!editable}
            onChange={(e) => { setLanguage(e.target.value as SmtpSettings['language']); }}>
            <option value="fr">français</option>
            <option value="en">English</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="smtp-user" className="d">{t('mail.username')}</label>
          <input id="smtp-user" className="box" value={username} maxLength={256} disabled={!editable} autoComplete="off"
            onChange={(e) => { setUsername(e.target.value); }} />
        </div>
        <div className="field">
          <label htmlFor="smtp-password" className="d">{t('mail.password')}</label>
          <input id="smtp-password" className="box" type="password" value={password} maxLength={512} disabled={!editable}
            autoComplete="new-password" placeholder={kept ? t('mail.passwordKept') : ''}
            onChange={(e) => { setPassword(e.target.value); }} />
          {editable && settings.has_password && sameRelay && password === '' && (
            <label className="check f">
              <input type="checkbox" checked={clearPassword} onChange={(e) => { setClearPassword(e.target.checked); }} /> {t('mail.passwordClear')}
            </label>
          )}
          {username !== '' && !hasPassword && <span className="bad">{t(settings.has_password && !clearPassword ? 'mail.passwordAgain' : 'mail.passwordNeeded')}</span>}
        </div>
        <div className="field">
          <label htmlFor="smtp-from" className="d">{t('mail.from')}</label>
          <input id="smtp-from" className="box" value={from} maxLength={254} disabled={!editable} placeholder="bastion@corp.example"
            aria-invalid={!fromOk} onChange={(e) => { setFrom(e.target.value); }} />
          {!fromOk && <span className="bad">{t('mail.badAddress')}</span>}
        </div>
        <div className="field">
          <label htmlFor="smtp-from-name" className="d">{t('mail.fromName')}</label>
          <input id="smtp-from-name" className="box" value={fromName} maxLength={64} disabled={!editable}
            onChange={(e) => { setFromName(e.target.value); }} />
        </div>
      </div>
      {editable ? (
        <div className="install-save">
          <button className="btn pri" type="submit" disabled={save.isPending || !valid}>
            {t('common.save')}
          </button>
        </div>
      ) : (
        <p className="f">{t('mail.readOnly')}</p>
      )}
      {save.isError && <ErrorLine error={save.error} />}
      {save.isSuccess && <p className="callout go" role="status">{t('mail.saved')}</p>}
      {settings.updated_at && (
        <p className="f">{t('install.updated', { at: fmt.dateTime(settings.updated_at), by: settings.updated_by ?? '—' })}</p>
      )}
    </form>
  );
}

function TestMail() {
  const t = useT();
  const send = useSendSmtpTest();
  const [to, setTo] = useState('');
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    send.mutate(to.trim());
  };
  return (
    <form onSubmit={submit} className="code-form">
      <label htmlFor="smtp-test" className="d">{t('mail.test')}</label>
      <input id="smtp-test" className="box" value={to} maxLength={254} placeholder="admin@corp.example"
        onChange={(e) => { setTo(e.target.value); }} />
      <button className="btn" type="submit" disabled={send.isPending || !validAddress(to.trim())}>
        {t('mail.testSend')}
      </button>
      {send.isError && <ErrorLine error={send.error} />}
      {send.data?.sent === true && <p className="callout go" role="status">{t('mail.testSent', { to: to.trim() })}</p>}
      {send.data?.sent === false && <p className="callout bad" role="alert">{t('mail.testFailed', { error: send.data.error ?? '' })}</p>}
    </form>
  );
}

export function MailSection() {
  const { permissions } = useSession();
  const q = useSmtpSettings();
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorLine error={q.error} />;
  const editable = permissions.has('installation:system:write');
  return (
    <>
      {/* Remounted on each saved change, so the form starts from what is stored. */}
      <Form key={q.data.updated_at ?? ''} settings={q.data} editable={editable} />
      {editable && <TestMail />}
    </>
  );
}
