// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import type { Schemas } from '../lib/http';
import { useUpdateAsset } from '../lib/inventory';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ErrorLine } from './ui';
import { webAddress } from '../lib/web';

type Asset = Schemas['Asset'];
type WebSettings = Schemas['WebSettings'];
type LoginMode = WebSettings['login_mode'];

const LOGIN: Record<LoginMode, Key> = { form: 'assets.webLogin.form', basic: 'assets.webLogin.basic', none: 'assets.webLogin.none' };

/**
 * How a web asset is opened (ADR-0125): the page, the sign-in the browser
 * makes with the account's credential, and the optional selectors of the
 * form. Shown on the asset page, changed in place with the right.
 */
export function WebSettingsPanel({ org, asset, canWrite }: { org: string; asset: Asset; canWrite: boolean }) {
  const t = useT();
  const update = useUpdateAsset(org, asset.id);
  const w: WebSettings = asset.web ?? { scheme: 'https', path: '/', login_mode: 'form' };
  const [editing, setEditing] = useState(false);
  const [scheme, setScheme] = useState<'https' | 'http'>(w.scheme);
  const [path, setPath] = useState(w.path);
  const [mode, setMode] = useState<LoginMode>(w.login_mode);
  const [userSel, setUserSel] = useState(w.username_selector ?? '');
  const [passSel, setPassSel] = useState(w.password_selector ?? '');
  const [submitSel, setSubmitSel] = useState(w.submit_selector ?? '');

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const body: WebSettings = { scheme, path: path.trim() || '/', login_mode: mode };
    if (mode === 'form') {
      if (userSel.trim()) body.username_selector = userSel.trim();
      if (passSel.trim()) body.password_selector = passSel.trim();
      if (submitSel.trim()) body.submit_selector = submitSel.trim();
    }
    update.mutate({ web: body }, { onSuccess: () => { setEditing(false); } });
  };

  if (!editing) {
    return (
      <div className="kv">
        <span>{t('assets.webUrl')}</span>
        <code>{webAddress(asset)}</code>
        <span>{t('assets.webLogin')}</span>
        <span>{t(LOGIN[w.login_mode])}</span>
        {(w.username_selector || w.password_selector || w.submit_selector) && (
          <>
            <span>{t('assets.webSelectors')}</span>
            <code>{[w.username_selector, w.password_selector, w.submit_selector].filter(Boolean).join('  ·  ')}</code>
          </>
        )}
        {w.scheme === 'http' && (
          <>
            <span />
            <span className="f warn">{t('assets.webHttp')}</span>
          </>
        )}
        <span />
        <span className="f">{t('assets.webHint')}</span>
        {canWrite && (
          <>
            <span />
            <span>
              <button type="button" className="btn" onClick={() => { setEditing(true); }}>
                {t('common.edit')}
              </button>
            </span>
          </>
        )}
      </div>
    );
  }
  return (
    <form onSubmit={submit} aria-label={t('assets.web')} className="form">
      <label htmlFor="web-scheme" className="d">
        {t('assets.webScheme')}
      </label>
      <select id="web-scheme" className="box" value={scheme} onChange={(e) => { setScheme(e.target.value === 'http' ? 'http' : 'https'); }}>
        <option value="https">HTTPS</option>
        <option value="http">HTTP</option>
      </select>
      <label htmlFor="web-path" className="d">
        {t('assets.webPath')}
      </label>
      <input id="web-path" className="box" maxLength={1024} spellCheck={false} pattern="/[^\s#\\]*" value={path} onChange={(e) => { setPath(e.target.value); }} />
      <label htmlFor="web-login" className="d">
        {t('assets.webLogin')}
      </label>
      <select id="web-login" className="box" value={mode} onChange={(e) => { setMode(e.target.value as LoginMode); }}>
        {(Object.keys(LOGIN) as LoginMode[]).map((m) => (
          <option key={m} value={m}>
            {t(LOGIN[m])}
          </option>
        ))}
      </select>
      {mode === 'form' && (
        <>
          <span className="d">{t('assets.webSelectors')}</span>
          <span className="f">{t('assets.webSelectorsHint')}</span>
          <label htmlFor="web-user" className="d">
            {t('assets.webUserSel')}
          </label>
          <input id="web-user" className="box" maxLength={512} spellCheck={false} placeholder="#username" value={userSel} onChange={(e) => { setUserSel(e.target.value); }} />
          <label htmlFor="web-pass" className="d">
            {t('assets.webPassSel')}
          </label>
          <input id="web-pass" className="box" maxLength={512} spellCheck={false} placeholder="input[type=password]" value={passSel} onChange={(e) => { setPassSel(e.target.value); }} />
          <label htmlFor="web-submit" className="d">
            {t('assets.webSubmitSel')}
          </label>
          <input id="web-submit" className="box" maxLength={512} spellCheck={false} placeholder="button[type=submit]" value={submitSel} onChange={(e) => { setSubmitSel(e.target.value); }} />
        </>
      )}
      {update.isError && <ErrorLine error={update.error} />}
      <span />
      <span className="actions">
        <button type="submit" className="btn pri" disabled={update.isPending}>
          {t('common.save')}
        </button>
        <button type="button" className="btn" onClick={() => { setEditing(false); }}>
          {t('common.cancel')}
        </button>
      </span>
    </form>
  );
}
