// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError } from '../lib/http';
import { useT } from '../lib/i18n';
import type { Account } from '../lib/inventory';
import { SCRIPT_FILE, ansiblePlaybook, networkCommand, pasteCommand, type SSHCA } from '../lib/sshca';
import { CopyButton, ErrorLine, Loading } from './ui';

const key = (org: string) => ['inventory', org, 'ssh-ca'];

function useSSHCA(org: string) {
  return useQuery({
    queryKey: key(org),
    // A missing authority is a state, not an error.
    queryFn: ({ signal }) =>
      api<SSHCA>('GET', `/orgs/${org}/ssh-ca`, undefined, signal).catch((e: unknown) => {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }),
    retry: (n, e) => !(e instanceof ApiError && (e.status === 403 || e.status === 503)) && n < 2,
  });
}

function save(name: string, text: string) {
  if (typeof URL.createObjectURL !== 'function') return;
  const url = URL.createObjectURL(new Blob([text], { type: 'text/x-shellscript' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Ephemeral SSH certificates (ADR-0120): the organization's authority in
 * OpenBao, set up in one click, and the command that has a server trust
 * it. Open on assets that have certificate accounts; folded otherwise.
 */
export function SSHCAPanel({ org, accounts, canWrite }: { org: string; accounts: Account[] | undefined; canWrite: boolean }) {
  const t = useT();
  const qc = useQueryClient();
  const ca = useSSHCA(org);
  const setUp = useMutation({
    mutationFn: () => api<SSHCA>('POST', `/orgs/${org}/ssh-ca`),
    onSuccess: (got) => { qc.setQueryData(key(org), { ...got, created: undefined }); },
  });
  const certified = (accounts ?? []).some((a) => a.credential_type === 'certificate');
  const unavailable = ca.error instanceof ApiError && ca.error.status === 503;
  const origin = typeof window === 'undefined' ? '' : window.location.origin;

  return (
    <section className="pn span2" aria-labelledby="ssh-ca-title">
      <details open={certified}>
        <summary className="sec">
          <b id="ssh-ca-title">{t('sshCA.title')}</b>
        </summary>
        <p className="f">{t('sshCA.help')}</p>
        {ca.isPending && <Loading />}
        {unavailable && <p className="d">{t('sshCA.unavailable')}</p>}
        {ca.isError && !unavailable && <ErrorLine error={ca.error} />}
        {ca.data === null && (
          <p>
            {t('sshCA.none')}{' '}
            {canWrite && (
              <button type="button" className="btn pri" disabled={setUp.isPending} onClick={() => { setUp.mutate(); }}>
                {t('sshCA.setUp')}
              </button>
            )}
          </p>
        )}
        {setUp.isError && <ErrorLine error={setUp.error} />}
        {ca.data && (
          <>
            <div className="kv">
              <span>{t('sshCA.fingerprint')}</span>
              <code className="fp">{ca.data.sha256}</code>
              <span>{t('sshCA.publicKey')}</span>
              <code className="fp">{ca.data.public_key}</code>
              <span />
              <span className="actions">
                <CopyButton text={ca.data.public_key} label={t('sshCA.copyKey')} />
              </span>
            </div>
            <div className="sec">
              <b>{t('sshCA.prepare')}</b>
            </div>
            <p className="f">{t('sshCA.what')}</p>
            <div className="sec">
              <b>{t('sshCA.network')}</b> <CopyButton text={networkCommand(origin, org)} label={t('sshCA.copyNetwork')} />
            </div>
            <pre className="box" aria-label={t('sshCA.network')}>
              {networkCommand(origin, org)}
            </pre>
            <p className="f">{t('sshCA.networkHint', { origin })}</p>
            <details>
              <summary className="sec">
                <b>{t('sshCA.paste')}</b>
              </summary>
              <div className="actions">
                <CopyButton text={pasteCommand(ca.data.setup_script)} label={t('sshCA.copyPaste')} />
              </div>
              <pre className="box" aria-label={t('sshCA.paste')}>
                {pasteCommand(ca.data.setup_script)}
              </pre>
            </details>
            <details>
              <summary className="sec">
                <b>{t('sshCA.ansible')}</b>
              </summary>
              <div className="actions">
                <button type="button" className="btn" onClick={() => { save(SCRIPT_FILE, ca.data?.setup_script ?? ''); }}>
                  {t('sshCA.download')}
                </button>
                <CopyButton text={ansiblePlaybook()} label={t('sshCA.copyAnsible')} />
              </div>
              <pre className="box" aria-label={t('sshCA.ansible')}>
                {ansiblePlaybook()}
              </pre>
            </details>
            <p className="f">{t('sshCA.then')}</p>
          </>
        )}
      </details>
    </section>
  );
}
