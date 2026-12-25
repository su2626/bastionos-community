// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type ChangeEvent } from 'react';
import { UpdateSection } from '../components/UpdateNotice';
import { ErrorLine, Loading } from '../components/ui';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import { limitKey, MAX_LICENSE_BYTES, reasonKey, useImportLicense, useLicense, useRemoveLicense, type LicenseState } from '../lib/license';
import { useSession } from '../lib/session';

/** Where the core's source is published (AGPL-3.0 §13, ADR-0118). */
const SOURCE_URL = 'https://github.com/su2626/bastionos-community';

/** A text field that a file can fill: license and registry files are text. */
function FileText({ id, label, value, onChange }: { id: string; label: string; value: string; onChange: (v: string) => void }) {
  const t = useT();
  const [tooLarge, setTooLarge] = useState(false);
  const pick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_LICENSE_BYTES) {
      setTooLarge(true);
      return;
    }
    setTooLarge(false);
    void file.text().then(onChange);
  };
  return (
    <>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <div>
        <textarea
          id={id}
          className="box"
          rows={4}
          spellCheck={false}
          maxLength={MAX_LICENSE_BYTES}
          value={value}
          onChange={(e) => { onChange(e.target.value); }}
        />
        <input type="file" accept=".json,.lic,application/json,text/plain" aria-label={t('license.pick', { what: label })} onChange={pick} />
        {tooLarge && <p className="bad">{t('license.tooLarge')}</p>}
      </div>
    </>
  );
}

function Status({ st }: { st: LicenseState }) {
  const t = useT();
  const fmt = useDateFormat();
  const lic = st.license;
  const tone = st.limited ? (st.status === 'none' ? 'd' : 'bad') : 'go';
  return (
    <section aria-labelledby="lic-status">
      <div className="sec">
        <b id="lic-status">{t('license.status')}</b>{' '}
        <span className={tone} role="status">
          {t(`license.st.${st.status}`)} · {t('license.tierOf', { tier: t(`license.tier.${st.tier}`) })}
        </span>
      </div>
      {st.clock_behind && <p className="bad">{t('license.clockBehind')}</p>}
      {st.status === 'invalid' && <p className="bad">{t(reasonKey(st.reason))}</p>}
      <p className={st.limited ? 'callout' : 'f'}>{st.limited ? t(limitKey(st.limited)) : t('license.premiumOn')}</p>
      <p className="f">{t('license.core')}</p>
      {lic && (
        <>
          <div className="set">
            <span className="d">{t('license.id')}</span>
            <span>
              {lic.license_id} · {lic.customer_id}
            </span>
          </div>
          <div className="set">
            <span className="d">{t('license.validity')}</span>
            <span>
              {fmt.date(lic.not_before)} → {fmt.date(lic.not_after)} · {t('license.graceUntil', { at: fmt.date(lic.grace_until) })}
            </span>
          </div>
          <div className="set">
            <span className="d">{t('license.edition')}</span>
            <span>{t(`license.ed.${lic.edition as LicenseState['edition']}`)}</span>
          </div>
          <div className="set">
            <span className="d">{t('license.modules')}</span>
            <span>{lic.modules.length ? lic.modules.join(', ') : '—'}</span>
          </div>
        </>
      )}
      {st.contact && (
        <div className="set">
          <span className="d">{t('license.contact')}</span>
          <span className={st.contact.overdue ? 'bad' : ''}>
            {st.contact.mode === 'isolated' ? (
              t('license.contactIsolated')
            ) : (
              <>
                {st.contact.last_at ? t('license.contactLast', { at: fmt.dateTime(st.contact.last_at) }) : t('license.contactNever')}
                {st.contact.closes_at && <> · {t(st.contact.replaced_at ? 'license.contactReplaced' : 'license.contactCloses', { at: fmt.dateTime(st.contact.closes_at) })}</>}
              </>
            )}
          </span>
        </div>
      )}
      {st.contact?.reporting_off && <p className="bad">{t('license.contactOff')}</p>}
      <div className="set">
        <span className="d">{t('license.seats')}</span>
        <span className={st.seats.overage_since ? 'bad' : ''}>
          {t('license.seatsUsed', { used: fmt.number(st.seats.used), entitled: fmt.number(st.seats.entitled) })}
        </span>
      </div>
      {st.seats.overage_since && st.seats.limited_from && (
        <p className="bad">
          {t('license.overage', { since: fmt.dateTime(st.seats.overage_since), until: fmt.dateTime(st.seats.limited_from) })}
        </p>
      )}
      <p className="f">{t('license.seatsNote')}</p>
      <div className="set">
        <span className="d">{t('license.assets')}</span>
        <span className={st.assets.overage_since ? 'bad' : ''}>
          {st.assets.max
            ? t('license.assetsUsed', { used: fmt.number(st.assets.used), max: fmt.number(st.assets.max) })
            : t('license.assetsUnlimited', { used: fmt.number(st.assets.used) })}
        </span>
      </div>
      {st.assets.overage_since && st.assets.refused_from && (
        <p className="bad">
          {new Date(st.assets.refused_from) <= new Date() || (st.assets.ceiling !== undefined && st.assets.used >= st.assets.ceiling)
            ? t('license.assetsRefused', { since: fmt.dateTime(st.assets.overage_since) })
            : t('license.assetsOverage', { since: fmt.dateTime(st.assets.overage_since), until: fmt.dateTime(st.assets.refused_from) })}
        </p>
      )}
      <p className="f">
        {t('license.assetsNote')}
        {st.assets.ceiling !== undefined && ' ' + t('license.assetsCeiling', { ceiling: fmt.number(st.assets.ceiling) })}
      </p>
      <div className="set">
        <span className="d">{t('license.installation')}</span>
        <code>{st.installation_id}</code>
      </div>
      <div className="set">
        <span className="d">{t('license.registry')}</span>
        <span>{st.registry_version ? `v${String(st.registry_version)}` : '—'}</span>
      </div>
      <div className="set">
        <span className="d">{t('license.source')}</span>
        <span>
          {t('license.sourceLicense')} ·{' '}
          <a href={SOURCE_URL} target="_blank" rel="noreferrer">
            {SOURCE_URL.replace('https://', '')}
          </a>
        </span>
      </div>
    </section>
  );
}

/**
 * A bundle holds both documents, as the body of PUT /system/license
 * ({"license": "…", "registry": "…"}, what "controlplane license dev"
 * prints, ADR-0081): it fills both fields. A license envelope has no such
 * string fields, so it is left as it is.
 */
function splitBundle(text: string): { license: string; registry?: string } | undefined {
  try {
    const v: unknown = JSON.parse(text);
    if (typeof v !== 'object' || v === null) return undefined;
    const { license, registry } = v as { license?: unknown; registry?: unknown };
    if (typeof license !== 'string' || (registry !== undefined && typeof registry !== 'string')) return undefined;
    return registry === undefined ? { license } : { license, registry };
  } catch {
    return undefined;
  }
}

/** The installation's license: status, seats, import and removal (EP-LIC-02). */
export function LicensePage() {
  const t = useT();
  const { permissions } = useSession();
  const canWrite = permissions.has('installation:license:write');
  const state = useLicense();
  const imp = useImportLicense();
  const remove = useRemoveLicense();
  const [license, setLicense] = useState('');
  const [registry, setRegistry] = useState('');
  const [confirm, setConfirm] = useState(false);

  const refusal = imp.error instanceof ApiError && imp.error.code === 'LICENSE_REFUSED' ? imp.error.reason : undefined;
  return (
    <>
      <div className="head">
        <h1>{t('license.title')}</h1>
        <span className="d">{t('license.subtitle')}</span>
      </div>
      <div className="pad">
        {state.isPending ? (
          <Loading />
        ) : state.isError ? (
          <ErrorLine error={state.error} />
        ) : (
          <Status st={state.data} />
        )}
        <UpdateSection />
        {canWrite && state.data && (
          <section aria-labelledby="lic-import">
            <div className="sec">
              <b id="lic-import">{t('license.import')}</b>
            </div>
            <form
              className="form"
              onSubmit={(e) => {
                e.preventDefault();
                if (!license.trim()) return;
                imp.mutate(
                  { license: license.trim(), ...(registry.trim() ? { registry: registry.trim() } : {}) },
                  { onSuccess: () => { setLicense(''); setRegistry(''); } },
                );
              }}
            >
              <FileText
                id="lic-file"
                label={t('license.file')}
                value={license}
                onChange={(v) => {
                  const b = splitBundle(v);
                  setLicense(b ? b.license : v);
                  if (b?.registry !== undefined) setRegistry(b.registry);
                }}
              />
              <FileText id="lic-registry" label={t('license.registryFile')} value={registry} onChange={setRegistry} />
              <p className="full f">{t('license.registryNote')}</p>
              <div className="full">
                <button type="submit" className="btn" disabled={imp.isPending || !license.trim()}>
                  {t('license.importGo')}
                </button>
              </div>
            </form>
            {refusal !== undefined ? (
              <p className="bad" role="alert">
                {t('license.refused')} {t(reasonKey(refusal))}
              </p>
            ) : (
              imp.isError && <ErrorLine error={imp.error} />
            )}
            {state.data.license !== undefined || state.data.status === 'invalid' ? (
              <div className="pad">
                {confirm ? (
                  <p>
                    {t('license.removeConfirm')}{' '}
                    <button
                      type="button"
                      className="btn"
                      disabled={remove.isPending}
                      onClick={() => { remove.mutate(undefined, { onSettled: () => { setConfirm(false); } }); }}
                    >
                      {t('license.removeGo')}
                    </button>{' '}
                    <button type="button" className="btn" onClick={() => { setConfirm(false); }}>
                      {t('common.cancel')}
                    </button>
                  </p>
                ) : (
                  <button type="button" className="btn" onClick={() => { setConfirm(true); }}>
                    {t('license.remove')}
                  </button>
                )}
                {remove.isError && <ErrorLine error={remove.error} />}
              </div>
            ) : null}
          </section>
        )}
      </div>
    </>
  );
}
