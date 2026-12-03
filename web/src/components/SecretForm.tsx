// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { useT } from '../lib/i18n';
import { useDeleteSecret, useDeleteTemplateSecret, useSetSecret, useSetTemplateSecret } from '../lib/inventory';
import { noSecret, secretBody, type CredentialType, type SecretInput } from '../lib/secrets';
import { TokenFields } from './SecretFields';
import { ErrorLine } from './ui';

/** What a secret is stored for: an account, or a reusable account (ADR-0028). */
export interface SecretOwner {
  id: string;
  username: string;
  credential_type: CredentialType;
  has_secret: boolean;
}

/** Stores, replaces or destroys a secret; the material is never read back. */
export function SecretForm({ org, account, onDone, template = false }: { org: string; account: SecretOwner; onDone: () => void; template?: boolean }) {
  const t = useT();
  const setAccount = useSetSecret(org);
  const delAccount = useDeleteSecret(org);
  const setTemplate = useSetTemplateSecret(org);
  const delTemplate = useDeleteTemplateSecret(org);
  const set = template ? setTemplate : setAccount;
  const del = template ? delTemplate : delAccount;
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [reveal, setReveal] = useState(false);
  const [token, setToken] = useState<SecretInput>(noSecret);
  const isKey = account.credential_type === 'ssh_key';
  const isToken = account.credential_type === 'token';
  const busy = set.isPending || del.isPending;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    del.reset();
    const body = isToken
      ? (secretBody('token', token) ?? { token: '' })
      : isKey
        ? { private_key: privateKey, ...(passphrase ? { passphrase } : {}) }
        : { password };
    set.mutate({ id: account.id, ...body }, { onSuccess: onDone });
  };
  const destroy = () => {
    set.reset();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    del.mutate(account.id, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} aria-label={t('accounts.secretTitle', { user: account.username })} className="form" autoComplete="off">
      <div className="full sec">
        <b>{t('accounts.secretTitle', { user: account.username })}</b>
      </div>
      {isToken ? (
        <TokenFields id="sec" value={token} onChange={setToken} required />
      ) : isKey ? (
        <>
          <label htmlFor="sec-key" className="d">
            {t('accounts.privateKey')}
          </label>
          <textarea
            id="sec-key"
            className={reveal ? 'box' : 'box masked'}
            required
            rows={6}
            maxLength={16384}
            autoFocus
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="off"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            value={privateKey}
            onChange={(e) => { setPrivateKey(e.target.value); }}
          />
          <span />
          <label className="check">
            <input type="checkbox" checked={reveal} onChange={(e) => { setReveal(e.target.checked); }} />
            {t('accounts.revealKey')}
          </label>
          <label htmlFor="sec-pass" className="d">
            {t('accounts.passphrase')}
          </label>
          <input
            id="sec-pass"
            className="box"
            type="password"
            autoComplete="new-password"
            maxLength={1024}
            placeholder={t('accounts.passphraseHint')}
            value={passphrase}
            onChange={(e) => { setPassphrase(e.target.value); }}
          />
        </>
      ) : (
        <>
          <label htmlFor="sec-pw" className="d">
            {t('accounts.password')}
          </label>
          <input
            id="sec-pw"
            className="box"
            type="password"
            required
            autoComplete="new-password"
            maxLength={1024}
            autoFocus
            value={password}
            onChange={(e) => { setPassword(e.target.value); }}
          />
        </>
      )}
      {account.has_secret && <p className="full f">{t('accounts.secretReplaceHint')}</p>}
      {set.isError && (
        <div className="full">
          <ErrorLine error={set.error} />
        </div>
      )}
      {del.isError && (
        <div className="full">
          <ErrorLine error={del.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy}>
          {t('accounts.secretSave')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        {account.has_secret && (
          <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
            {confirming ? t('accounts.secretDeleteConfirm') : t('accounts.secretDelete')}
          </button>
        )}
      </div>
    </form>
  );
}
