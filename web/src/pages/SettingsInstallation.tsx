// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import {
  CODE,
  LOSS_LIMIT_MAX,
  LOSS_LIMIT_MIN,
  cleanCode,
  useInstallationSettings,
  useSetInstallationSettings,
  type InstallationSettings,
} from '../lib/panic';
import { useSession } from '../lib/session';

/*
 * Installation settings (ADR-0047): how long the gateways keep open
 * connections while the control plane is out of reach, and whether a full
 * freeze may also seal OpenBao. Changed with a code of the authenticator
 * app, by those who configure panic mode.
 */

type Mode = 'gateway' | 'never' | 'custom';
const UNITS = { s: 1, min: 60, h: 3600 } as const;
type Unit = keyof typeof UNITS;

/** The largest unit that shows the limit without a fraction. */
function split(seconds: number): { n: string; unit: Unit } {
  const unit: Unit = seconds % 3600 === 0 ? 'h' : seconds % 60 === 0 ? 'min' : 's';
  return { n: String(seconds / UNITS[unit]), unit };
}

function Form({
  settings,
  editable,
  save,
}: {
  settings: InstallationSettings;
  editable: boolean;
  save: ReturnType<typeof useSetInstallationSettings>;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const limit = settings.gateway_loss_limit_seconds;
  const [mode, setMode] = useState<Mode>(limit === undefined ? 'gateway' : limit === 0 ? 'never' : 'custom');
  const [value, setValue] = useState(() => split(limit ? limit : 900));
  const [seal, setSeal] = useState(settings.openbao_seal_allowed);
  const [code, setCode] = useState('');

  const seconds = Number(value.n) * UNITS[value.unit];
  const valid = mode !== 'custom' || (Number.isInteger(seconds) && seconds >= LOSS_LIMIT_MIN && seconds <= LOSS_LIMIT_MAX);
  const next = mode === 'gateway' ? undefined : mode === 'never' ? 0 : seconds;
  const changed = next !== limit || seal !== settings.openbao_seal_allowed;
  // Why sealing cannot be allowed on this installation, if it cannot.
  const self = settings.openbao_self_unsealing === true;
  const noSeal = !settings.openbao_configured ? t('install.seal.noOpenBao') : (settings.openbao_seal_refusal ?? '');

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    save.mutate(
      { openbao_seal_allowed: seal, code: cleanCode(code), ...(next === undefined ? {} : { gateway_loss_limit_seconds: next }) },
      { onSettled: () => { setCode(''); } },
    );
  };

  return (
    <form aria-label={t('settings.installation')} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{t('install.loss')}</b></div>
      <p className="f">{t('install.lossHint')}</p>
      <div className="install-choice" role="radiogroup" aria-label={t('install.loss')}>
        {(['gateway', 'never', 'custom'] as const).map((m) => (
          <label key={m} className="check">
            <input type="radio" name="loss-mode" checked={mode === m} disabled={!editable} onChange={() => { setMode(m); }} />{' '}
            {t(`install.loss.${m}`)}
          </label>
        ))}
        {mode === 'custom' && (
          <span className="install-limit">
            <input
              className="box"
              type="number"
              min={1}
              step={1}
              aria-label={t('install.loss.value')}
              aria-invalid={!valid}
              disabled={!editable}
              value={value.n}
              onChange={(e) => { setValue({ ...value, n: e.target.value }); }}
            />
            <select
              className="box"
              aria-label={t('install.loss.unit')}
              disabled={!editable}
              value={value.unit}
              onChange={(e) => { setValue({ ...value, unit: e.target.value as Unit }); }}
            >
              {(Object.keys(UNITS) as Unit[]).map((u) => <option key={u} value={u}>{t(`install.unit.${u}`)}</option>)}
            </select>
            {!valid && <span className="bad">{t('install.loss.bounds')}</span>}
          </span>
        )}
      </div>
      {mode === 'never' && <p className="callout bad">{t('install.loss.neverWarning')}</p>}

      <div className="sec"><b>{t('install.seal')}</b></div>
      <p className="f">{t('install.sealHint')}</p>
      <label>
        <input type="checkbox" checked={seal} disabled={!editable || (noSeal !== '' && !seal)} onChange={(e) => { setSeal(e.target.checked); }} />{' '}
        {t('install.seal.allow')}
      </label>
      {noSeal !== '' && <p className="f">{noSeal}</p>}
      {seal && noSeal === '' && <p className="callout">{t(self ? 'install.seal.warningSelf' : 'install.seal.warning')}</p>}
      {seal && settings.openbao_seal_permitted === false && <p className="callout bad">{t(self ? 'install.seal.noRightSelf' : 'install.seal.noRight')}</p>}

      {editable ? (
        <div className="install-save">
          <label htmlFor="install-code" className="d">{t('panic.code')}</label>
          <input
            id="install-code"
            className="box code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={7}
            placeholder="000000"
            value={code}
            onChange={(e) => { setCode(e.target.value); }}
          />
          <button className="btn pri" type="submit" disabled={save.isPending || !changed || !valid || !CODE.test(cleanCode(code))}>
            {t('common.save')}
          </button>
        </div>
      ) : (
        <p className="f">{t('install.readOnly')}</p>
      )}
      {save.isError && <ErrorLine error={save.error} />}
      {save.isSuccess && !changed && <p className="callout go" role="status">{t('install.saved')}</p>}
      {settings.updated_at && (
        <p className="f">{t('install.updated', { at: fmt.dateTime(settings.updated_at), by: settings.updated_by_username ?? '—' })}</p>
      )}
    </form>
  );
}

export function InstallationSection() {
  const { permissions } = useSession();
  const settings = useInstallationSettings(true);
  const save = useSetInstallationSettings();
  if (settings.isPending) return <Loading />;
  if (settings.isError) return <ErrorLine error={settings.error} />;
  // Remounted on each saved change, so the form starts from what is stored.
  return (
    <Form
      key={settings.data.updated_at ?? ''}
      settings={settings.data}
      editable={permissions.has('installation:panic:configure')}
      save={save}
    />
  );
}
