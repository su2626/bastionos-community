// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { ErrorLine } from './ui';
import { ApiError } from '../lib/http';
import { useT } from '../lib/i18n';
import { nodePaths, useNodes } from '../lib/inventory';
import { CODE, cleanCode } from '../lib/panic';
import { MIN_EXPORT_PASSPHRASE, useExportAccountSecrets } from '../lib/secretExport';

/** Exports the accounts with their secrets, encrypted with a passphrase chosen here (ADR-0132). */
export function SecretsExportPanel({ org, onClose }: { org: string; onClose: () => void }) {
  const t = useT();
  const nodes = useNodes(org);
  const run = useExportAccountSecrets(org);
  const [node, setNode] = useState('');
  const [pass, setPass] = useState('');
  const [again, setAgain] = useState('');
  const [code, setCode] = useState('');
  const paths = [...nodePaths(nodes.data?.items ?? []).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const short = Array.from(pass).length < MIN_EXPORT_PASSPHRASE; // code points, as the server counts
  const differ = again !== '' && again !== pass;
  const codeOK = CODE.test(cleanCode(code));

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (short || pass !== again || !codeOK) return;
    run.mutate(
      { passphrase: pass, code: cleanCode(code), ...(node ? { node_id: node } : {}) },
      {
        // A code serves once, accepted or not.
        onSettled: () => {
          setCode('');
        },
        onSuccess: () => {
          setPass('');
          setAgain('');
        },
      },
    );
  };

  return (
    <div className="pn">
      <form className="form" onSubmit={submit} autoComplete="off" aria-label={t('sx.title')}>
        <div className="full sec">
          <b>{t('sx.title')}</b>
          <span className="r">
            <button className="btn" type="button" onClick={onClose}>
              {t('common.close')}
            </button>
          </span>
        </div>
        <details className="full">
          <summary aria-label={t('sx.info')}>ⓘ</summary>
          <p className="f">{t('sx.help')}</p>
        </details>
        <label htmlFor="sx-node" className="d">
          {t('assets.node')}
        </label>
        <select
          id="sx-node"
          className="box"
          value={node}
          onChange={(e) => {
            setNode(e.target.value);
          }}
        >
          <option value="">{t('sx.allNodes')}</option>
          {paths.map(([id, path]) => (
            <option key={id} value={id}>
              {path}
            </option>
          ))}
        </select>
        <label htmlFor="sx-pass" className="d">
          {t('sx.passphrase')}
        </label>
        <input
          id="sx-pass"
          className="box"
          type="password"
          autoComplete="new-password"
          required
          minLength={MIN_EXPORT_PASSPHRASE}
          maxLength={1024}
          value={pass}
          onChange={(e) => {
            setPass(e.target.value);
          }}
        />
        <label htmlFor="sx-again" className="d">
          {t('sx.again')}
        </label>
        <input
          id="sx-again"
          className="box"
          type="password"
          autoComplete="new-password"
          required
          maxLength={1024}
          value={again}
          onChange={(e) => {
            setAgain(e.target.value);
          }}
        />
        <label htmlFor="sx-code" className="d">
          {t('panic.code')}
        </label>
        <input
          id="sx-code"
          className="box code"
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          maxLength={40}
          placeholder="000000"
          value={code}
          aria-invalid={code !== '' && !codeOK}
          onChange={(e) => {
            setCode(e.target.value);
          }}
        />
        {pass !== '' && short && <p className="full f">{t('sx.short', { n: MIN_EXPORT_PASSPHRASE })}</p>}
        {differ && <p className="full f bad">{t('sx.differ')}</p>}
        {run.isError &&
          (run.error instanceof ApiError && run.error.code === 'MFA_REQUIRED' ? (
            <p className="full f bad" role="alert">
              {t('sx.noMfa')}
            </p>
          ) : (
            <div className="full">
              <ErrorLine error={run.error} />
            </div>
          ))}
        {run.isSuccess && (
          <p className="full callout" role="status">
            {t('sx.done')}
          </p>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={run.isPending || short || pass !== again || !codeOK}>
            {run.isPending ? t('sx.exporting') : t('sx.export')}
          </button>
        </div>
      </form>
    </div>
  );
}
