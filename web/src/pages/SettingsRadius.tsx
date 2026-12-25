// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import {
  RADIUS_MAX_SERVERS,
  RADIUS_SECRET_MAX,
  RADIUS_SECRET_MIN,
  serverList,
  useRadiusSettings,
  useSetRadiusSettings,
  type RadiusSettings,
} from '../lib/radius';
import { useSession } from '../lib/session';

/*
 * RADIUS as the second factor (ADR-0102): while on, every user who signs
 * in with a password gives the code of their token. An Enterprise
 * function: the server answers EDITION_REQUIRED when the license does not
 * open it, which the error line says.
 */

/** A server with the default port when it names none, as the API returns it. */
const withPort = (s: string) => (/:\d+$/.test(s) ? s : `${s}:1812`);

function Form({ settings, editable }: { settings: RadiusSettings; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const save = useSetRadiusSettings();
  const [enabled, setEnabled] = useState(settings.enabled);
  const [servers, setServers] = useState(settings.servers.join('\n'));
  const [secret, setSecret] = useState('');
  const [nas, setNas] = useState(settings.nas_identifier);
  const [timeout, setTimeoutSeconds] = useState(String(settings.timeout_seconds));
  const [attr, setAttr] = useState(settings.user_attribute);

  const list = serverList(servers);
  const seconds = Number(timeout);
  // The stored secret serves only the servers it was typed for.
  const known = settings.servers.map(withPort);
  const again = settings.has_secret && secret === '' && list.some((s) => !known.includes(withPort(s)));
  const secretOk = secret === '' || (secret.length >= RADIUS_SECRET_MIN && secret.length <= RADIUS_SECRET_MAX);
  const valid =
    list.length <= RADIUS_MAX_SERVERS &&
    Number.isInteger(seconds) && seconds >= 1 && seconds <= 30 &&
    nas.trim() !== '' &&
    secretOk &&
    !again &&
    (!enabled || (list.length > 0 && (settings.has_secret || secret !== '')));

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    save.mutate(
      {
        enabled,
        servers: list,
        nas_identifier: nas.trim(),
        timeout_seconds: seconds,
        user_attribute: attr,
        ...(secret !== '' ? { secret } : {}),
      },
      { onSettled: () => { setSecret(''); } },
    );
  };

  return (
    <form aria-label={t('radius.title')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('radius.title')}</b>{' '}
        <span className={settings.active ? 'go' : 'd'}>{settings.active ? t('radius.active') : t('radius.inactive')}</span>
      </div>
      <p className="f">{t('radius.hint')}</p>
      {settings.enabled && !settings.active && <p className="callout">{t('radius.closed')}</p>}
      <label>
        <input type="checkbox" checked={enabled} disabled={!editable} onChange={(e) => { setEnabled(e.target.checked); }} />{' '}
        {t('radius.enable')}
      </label>

      <div className="field">
        <label htmlFor="radius-servers" className="d">{t('radius.servers')}</label>
        <textarea
          id="radius-servers"
          className="box"
          rows={3}
          spellCheck={false}
          disabled={!editable}
          placeholder={'radius1.corp.example\nradius2.corp.example:1812'}
          value={servers}
          onChange={(e) => { setServers(e.target.value); }}
        />
        <span className="f">{t('radius.serversHint', { n: String(RADIUS_MAX_SERVERS) })}</span>
        {list.length > RADIUS_MAX_SERVERS && <span className="bad">{t('radius.tooMany', { n: String(RADIUS_MAX_SERVERS) })}</span>}
      </div>

      <div className="field">
        <label htmlFor="radius-secret" className="d">{t('radius.secret')}</label>
        <input
          id="radius-secret"
          className="box"
          type="password"
          autoComplete="new-password"
          maxLength={RADIUS_SECRET_MAX}
          disabled={!editable}
          placeholder={settings.has_secret && !again ? t('radius.secretKept') : ''}
          value={secret}
          onChange={(e) => { setSecret(e.target.value); }}
        />
        <span className="f">{t('radius.secretHint', { n: String(RADIUS_SECRET_MIN) })}</span>
        {again && <span className="bad">{t('common.secretAgain')}</span>}
        {!secretOk && <span className="bad">{t('radius.secretBounds', { min: String(RADIUS_SECRET_MIN), max: String(RADIUS_SECRET_MAX) })}</span>}
      </div>

      <div className="field">
        <label htmlFor="radius-attr" className="d">{t('radius.userAttribute')}</label>
        <select
          id="radius-attr"
          className="box"
          disabled={!editable}
          value={attr}
          onChange={(e) => { setAttr(e.target.value as RadiusSettings['user_attribute']); }}
        >
          <option value="username">{t('radius.attr.username')}</option>
          <option value="email">{t('radius.attr.email')}</option>
        </select>
      </div>

      <div className="field">
        <label htmlFor="radius-nas" className="d">{t('radius.nas')}</label>
        <input id="radius-nas" className="box" maxLength={64} disabled={!editable} value={nas} onChange={(e) => { setNas(e.target.value); }} />
      </div>

      <div className="field">
        <label htmlFor="radius-timeout" className="d">{t('radius.timeout')}</label>
        <input
          id="radius-timeout"
          className="box"
          type="number"
          min={1}
          max={30}
          step={1}
          disabled={!editable}
          value={timeout}
          onChange={(e) => { setTimeoutSeconds(e.target.value); }}
        />
      </div>

      <p className="f">{t('radius.fallback')}</p>

      {editable ? (
        <div className="install-save">
          <button className="btn pri" type="submit" disabled={save.isPending || !valid}>
            {t('common.save')}
          </button>
        </div>
      ) : (
        <p className="f">{t('radius.readOnly')}</p>
      )}
      {save.isError && <ErrorLine error={save.error} />}
      {save.isSuccess && <p className="callout go" role="status">{t('install.saved')}</p>}
      {settings.updated_at && (
        <p className="f">{t('install.updated', { at: fmt.dateTime(settings.updated_at), by: settings.updated_by ?? '—' })}</p>
      )}
    </form>
  );
}

export function RadiusSection() {
  const { permissions } = useSession();
  const settings = useRadiusSettings();
  if (settings.isPending) return <Loading />;
  if (settings.isError) return <ErrorLine error={settings.error} />;
  // Remounted on each saved change, so the form starts from what is stored.
  return <Form key={settings.data.updated_at ?? ''} settings={settings.data} editable={permissions.has('installation:users:write')} />;
}
