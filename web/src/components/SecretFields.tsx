// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useT } from '../lib/i18n';
import type { CredentialType, SecretInput } from '../lib/secrets';

/**
 * The secret fields of a creation form, for a password, an SSH key or a
 * token. They
 * sit in a `.form` grid; leaving them empty creates the account without a
 * secret, to be stored later.
 */
export function SecretFields({ id, type, value, onChange, disabled = false, org, username, ssh = false }: { id: string; type: CredentialType; value: SecretInput; onChange: (v: SecretInput) => void; disabled?: boolean; org?: string; username?: string; ssh?: boolean }) {
  const t = useT();
  const [reveal, setReveal] = useState(false);
  if (type === 'password') {
    return (
      <>
        <label htmlFor={`${id}-pw`} className="d">
          {t('accounts.password')}
        </label>
        <input
          id={`${id}-pw`}
          className="box"
          type="password"
          autoComplete="new-password"
          maxLength={1024}
          disabled={disabled}
          placeholder={t('accounts.secretLater')}
          value={value.password}
          onChange={(e) => { onChange({ ...value, password: e.target.value }); }}
        />
      </>
    );
  }
  if (type === 'token') {
    return <TokenFields id={id} value={value} onChange={onChange} disabled={disabled} />;
  }
  if (type === 'certificate') {
    return <CertificateFields id={id} value={value} onChange={onChange} disabled={disabled} org={ssh ? undefined : org} username={username} ssh={ssh} />;
  }
  return (
    <>
      <label htmlFor={`${id}-key`} className="d">
        {t('accounts.privateKey')}
      </label>
      <textarea
        id={`${id}-key`}
        className={reveal ? 'box' : 'box masked'}
        rows={4}
        maxLength={16384}
        disabled={disabled}
        spellCheck={false}
        autoCorrect="off"
        autoCapitalize="off"
        placeholder={t('accounts.secretLater')}
        value={value.privateKey}
        onChange={(e) => { onChange({ ...value, privateKey: e.target.value }); }}
      />
      <span />
      <label className="check">
        <input type="checkbox" checked={reveal} onChange={(e) => { setReveal(e.target.checked); }} />
        {t('accounts.revealKey')}
      </label>
      <label htmlFor={`${id}-pass`} className="d">
        {t('accounts.passphrase')}
      </label>
      <input
        id={`${id}-pass`}
        className="box"
        type="password"
        autoComplete="new-password"
        maxLength={1024}
        disabled={disabled}
        placeholder={t('accounts.passphraseHint')}
        value={value.passphrase}
        onChange={(e) => { onChange({ ...value, passphrase: e.target.value }); }}
      />
    </>
  );
}

/**
 * A bearer token, such as a Kubernetes service account's, and the PEM
 * certificate of the authority that signed the server's (ADR-0072).
 */
export function TokenFields({
  id,
  value,
  onChange,
  disabled = false,
  required = false,
}: {
  id: string;
  value: SecretInput;
  onChange: (v: SecretInput) => void;
  disabled?: boolean;
  required?: boolean;
}) {
  const t = useT();
  const [reveal, setReveal] = useState(false);
  return (
    <>
      <label htmlFor={`${id}-token`} className="d">
        {t('accounts.token')}
      </label>
      <textarea
        id={`${id}-token`}
        className={reveal ? 'box' : 'box masked'}
        rows={3}
        maxLength={16384}
        required={required}
        disabled={disabled}
        spellCheck={false}
        autoCorrect="off"
        autoCapitalize="off"
        placeholder={required ? undefined : t('accounts.secretLater')}
        value={value.token}
        onChange={(e) => { onChange({ ...value, token: e.target.value }); }}
      />
      <span />
      <label className="check">
        <input type="checkbox" checked={reveal} onChange={(e) => { setReveal(e.target.checked); }} />
        {t('accounts.revealToken')}
      </label>
      <label htmlFor={`${id}-ca`} className="d">
        {t('accounts.caCertificate')}
      </label>
      <textarea
        id={`${id}-ca`}
        className="box"
        rows={4}
        maxLength={65536}
        disabled={disabled}
        spellCheck={false}
        autoCorrect="off"
        autoCapitalize="off"
        placeholder="-----BEGIN CERTIFICATE-----"
        aria-describedby={`${id}-ca-hint`}
        value={value.caCertificate}
        onChange={(e) => { onChange({ ...value, caCertificate: e.target.value }); }}
      />
      <span />
      <p id={`${id}-ca-hint`} className="f">
        {t('accounts.caHint')}
      </p>
    </>
  );
}

/**
 * A client certificate OpenBao issues for each connection (ADR-0090): the
 * only secret is an optional password, which Redis always needs. The
 * server trusts the database's own authority (ClientCAPanel, ADR-0091).
 * On an SSH server, an SSH certificate the organization's authority signs
 * for each connection (SSHCAPanel, ADR-0120).
 */
function CertificateFields({ id, value, onChange, disabled, org, username, ssh }: { id: string; value: SecretInput; onChange: (v: SecretInput) => void; disabled: boolean; org?: string | undefined; username?: string | undefined; ssh: boolean }) {
  const t = useT();
  return (
    <>
      <p id={`${id}-cert-help`} className="full f">
        {t(ssh ? 'accounts.sshCertificateHelp' : 'accounts.certificateHelp')}
      </p>
      {org && (
        <p className="full f">
          {t('accounts.certificateSubject')} <code>{`/O=BastionOS/CN=${username || '<user>'}/serialNumber=${org}`}</code>
        </p>
      )}
      <label htmlFor={`${id}-pw`} className="d">
        {t('accounts.password')}
      </label>
      <input
        id={`${id}-pw`}
        className="box"
        type="password"
        autoComplete="new-password"
        maxLength={1024}
        disabled={disabled}
        aria-describedby={`${id}-cert-help`}
        placeholder={t(ssh ? 'accounts.sshCertificatePassword' : 'accounts.certificatePassword')}
        value={value.password}
        onChange={(e) => { onChange({ ...value, password: e.target.value }); }}
      />
    </>
  );
}
